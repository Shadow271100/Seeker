using static Seeker.Desktop.DashboardTheme;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private void DependencyPicker(Button button,RouteView direct,RouteView proxy,TextBox related)
    {
        button.Click+=(_,_)=>{
            var sites=direct.Values.Concat(proxy.Values).Where(BrowserSites.Valid).Distinct().ToArray();
            if(sites.Length==0){MessageBox.Show(this,"Добавьте домен в Direct или Proxy.","Seeker");return;}
            using var dialog=new Form { Text="Зависимости сайта",Size=new Size(700,550),MinimumSize=new Size(530,420),
                StartPosition=FormStartPosition.CenterParent,BackColor=Background,ForeColor=DashboardTheme.Text,
                Font=new Font("Segoe UI",10),Padding=new Padding(12) };
            var selector=new DarkChoice { Dock=DockStyle.Top };
            selector.Items.AddRange(sites);
            var hint=new Label { Dock=DockStyle.Top,Height=88,ForeColor=Muted,Padding=new Padding(0,8,0,0) };
            var view=new RouteView(false) { Dock=DockStyle.Fill };
            var add=PageButton("Добавить отмеченные",true);
            var suggestions=PageButton("Найти зависимости");
            add.Dock=suggestions.Dock=DockStyle.Bottom;
            dialog.Controls.AddRange([view,hint,selector,add,suggestions]);
            string Site()=>(string)selector.SelectedItem!;
            using var poll=new System.Windows.Forms.Timer { Interval=1200 };
            var cmp=StringComparer.OrdinalIgnoreCase;
            var found=new Dictionary<string,string>(cmp);
            CancellationTokenSource? active=null;
            string status="";
            void UpdateRows()
            {
                var site=Site();
                var rows=BrowserSites.Related(systemTun?.RecentEvents??[],site,sites,Environment.TickCount64);
                var all=new Dictionary<string,string>(found,cmp);
                foreach(var host in learned?.Dependencies(site)??[])all.TryAdd(host,"Авто");
                foreach(var row in rows)
                    all[row.Host]=(all.TryGetValue(row.Host,out var label)?label+" + ":"")+"TUN"+(row.Failed?" · ошибка":"");
                foreach(var pair in Lines(related).Select(SplitPair).Where(p=>p.Length==2 && p.Contains(site,cmp)))
                    all.Remove(pair.FirstOrDefault(x=>!cmp.Equals(x,site))??site);
                foreach(var root in sites)
                    if(direct.Links.DependsOn(site,root) || !direct.Links.Map.TryGetValue(root,out var parents) || parents.Contains(site,cmp))all.Remove(root);
                hint.Text=status+" Отметьте нужные адреса. HTML, JS и CNAME — подсказки. "+
                    (systemTun==null?"TUN выключен.":"TUN показывает совпадения за 5 минут.")+
                    " Общие адреса получат отдельное правило.";
                view.BeginUpdate();
                try
                {
                    foreach(var (host,source) in all)
                    {
                        var item=view.Items[host]??view.Items.Add(host,host,-1);
                        bool shared=Lines(related).Select(SplitPair).Any(p=>p.Contains(host,cmp));
                        var text=host+"   ·   "+source+(shared?"   ·   общий":"");
                        if(item.Text!=text)item.Text=text;
                        item.ToolTipText=text;
                    }
                    foreach(var item in view.Items.Cast<ListViewItem>().Where(i=>!i.Checked && !all.ContainsKey(i.Name)).ToArray())item.Remove();
                }
                finally{view.EndUpdate();}
            }
            void Reset()
            {
                active?.Cancel();active=null;
                suggestions.Enabled=true;
                found.Clear();view.Fill([]);
                status="Поиск загрузит страницу и её скрипты по HTTPS.";
                UpdateRows();
            }
            poll.Tick+=(_,_)=>UpdateRows();
            selector.SelectedIndexChanged+=(_,_)=>Reset();
            suggestions.Click+=async (_,_)=>{
                var site=Site();
                if(connection!=null && systemTun==null){status="Для проверки через VPN включите TUN.";UpdateRows();return;}
                using var stop=new CancellationTokenSource();
                active=stop;
                suggestions.Enabled=false;
                status="Идёт поиск…";UpdateRows();
                try
                {
                    var result=await Task.Run(()=>SiteDiscovery.Find(site,stop.Token),stop.Token);
                    if(active!=stop || dialog.IsDisposed)return;
                    found=result.Hosts;status=result.Status;
                }
                catch(Exception){if(active==stop)status="Не удалось проверить сайт.";}
                finally
                {
                    if(active==stop && !dialog.IsDisposed){active=null;suggestions.Enabled=true;UpdateRows();}
                }
            };
            add.Click+=(_,_)=>{
                if(view.CheckedItems.Count==0)return;
                var pairs=Lines(related).ToList();
                var next=new Ownership(direct.Links.Export());
                foreach(ListViewItem item in view.CheckedItems)
                {
                    if(next.Map.ContainsKey(item.Name))next.Add(item.Name,[Site()]);
                    else pairs.Add(Site()+" "+item.Name);
                }
                var d=direct.Values.ToList();var p=proxy.Values.ToList();
                if(!PromoteShared(pairs,d,p,host=>{
                    var answer=MessageBox.Show(dialog,$"Для {host} указаны разные маршруты. Создать самостоятельное правило?\nДа — Proxy. Нет — Direct. Отмена — вернуться к выбору.","Общий адрес",MessageBoxButtons.YesNoCancel);
                    return answer==DialogResult.Cancel?null:answer==DialogResult.Yes;
                },next))return;
                foreach(var entry in next.Map)direct.Links.Map[entry.Key]=entry.Value;
                direct.Fill(d);proxy.Fill(p);
                related.Lines=pairs.ToArray();
                dialog.DialogResult=DialogResult.OK;
            };
            var selected=direct.SelectedItems.Cast<ListViewItem>().Concat(proxy.SelectedItems.Cast<ListViewItem>()).FirstOrDefault();
            selector.SelectedIndex=Math.Max(0,Array.IndexOf(sites,selected?.Name));
            Reset();poll.Start();
            dialog.ShowDialog(this);
            poll.Stop();active?.Cancel();active=null;
        };
    }

    private static string[] SplitPair(string line)=>line.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries);
    private static bool PromoteShared(List<string> pairs,List<string> direct,List<string> proxy,Func<string,bool?> choose,Ownership? links=null)
    {
        var cmp=StringComparer.OrdinalIgnoreCase;
        var roots=direct.Concat(proxy).ToHashSet(cmp);
        var owners=new Dictionary<string,HashSet<string>>(cmp);
        foreach(var p in pairs.Select(SplitPair).Where(p=>p.Length==2))
        {
            if(roots.Contains(p[0])==roots.Contains(p[1]))continue;
            var owner=roots.Contains(p[0])?p[0]:p[1];
            var host=roots.Contains(p[0])?p[1]:p[0];
            if(!owners.TryGetValue(host,out var set))owners[host]=set=new(cmp);
            set.Add(owner);
        }
        foreach(var (host,set) in owners.Where(x=>x.Value.Count>1))
        {
            bool? via=set.All(x=>proxy.Contains(x,cmp))?true:set.All(x=>direct.Contains(x,cmp))?false:choose(host);
            if(!via.HasValue)return false;
            links?.Add(host,set);
            (via.Value?proxy:direct).Add(host);
            pairs.RemoveAll(line=>SplitPair(line) is [var a,var b] &&
                (cmp.Equals(host,a)&&set.Contains(b) || cmp.Equals(host,b)&&set.Contains(a)));
        }
        return true;
    }
}
