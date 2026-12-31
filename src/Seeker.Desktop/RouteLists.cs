using System.Diagnostics;
using System.Xml.Linq;
using static Seeker.Core.WindowsNetworkObserver;
using Seeker.Core;
using static Seeker.Desktop.DashboardTheme;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private sealed class RouteView : ListView
    {
        private readonly bool apps;
        internal sealed record AutoRow(string Value,LearnedRoute? Route,string? Related=null);
        internal readonly List<AutoRow> Removed=[];
        internal readonly List<LearnedRoute> PinnedEndpoints=[];
        internal Action? TreeChanged;
        internal ProcessLink[] Graph=>lastGraph;
        internal Func<IEnumerable<AutoRow>>? Automatic;
        internal Func<string,string?>? Dependencies;
        internal void ShowDependencies(string parent,string details)
        {
            using var dialog=new Form {Text="Зависимости",Size=new Size(500,400),MinimumSize=new Size(320,220),
                StartPosition=FormStartPosition.CenterParent,BackColor=Surface,ForeColor=DashboardTheme.Text};
            var tree=new TreeView {Dock=DockStyle.Fill,BackColor=Surface,ForeColor=DashboardTheme.Text,
                BorderStyle=BorderStyle.None,Font=Font,LineColor=Muted,ShowNodeToolTips=true};
            var root=tree.Nodes.Add(apps?Path.GetFileName(parent):parent);
            root.ToolTipText=parent;
            foreach(var value in details.Split('\n'))root.Nodes.Add(value);
            root.Expand();
            dialog.Controls.Add(tree);
            dialog.ShowDialog(this);
        }
        internal void DrawAutomatic()
        {
            if(Automatic==null)return;
            var marked=Items.Cast<ListViewItem>().Where(i=>i.Checked && i.Tag is AutoRow).Select(i=>i.Tag).ToHashSet();
            foreach(var old in Items.Cast<ListViewItem>().Where(i=>i.Tag is AutoRow).ToArray())Items.Remove(old);
            foreach(var row in Automatic().Except(Removed))
            {
                var label=apps?Path.GetFileName(row.Value):row.Route!.Caption;
                if(row.Related!=null)label+="  (+"+row.Related.Split('\n').Length+")";
                var item=Items.Add("auto-"+Items.Count,(row.Route?.ForecastParent!=null?"Прогноз · ":"Авто · ")+label,-1);
                item.Tag=row;
                item.ToolTipText=row.Related!=null?row.Value+"\nЗависимости\n"+row.Related:
                    row.Route is {Web:false} r?$"{r.Host}\nТолько {(r.Udp?"UDP":"TCP")}, порт {r.Port}":row.Value;
                if(row.Route?.ForecastParent is {} parent)item.ToolTipText+="\nСайт: "+parent;
                item.ForeColor=Teal;
                item.Checked=marked.Contains(row);
            }
        }
        internal void ToggleAll()
        {
            if(OwnerDraw && folded.Count>0){folded.Clear();ShowChildren(lastGraph);}
            var rows=Items.Cast<ListViewItem>().Where(i=>i.Tag is not string).ToArray();
            bool mark=rows.Any(i=>!i.Checked);
            BeginUpdate();
            try
            {
                SelectedItems.Clear();
                foreach(var row in rows)row.Checked=mark;
            }
            finally { EndUpdate();Invalidate(); }
        }
        internal void RemoveAutomatic(AutoRow row)
        {
            Removed.Add(row);DrawAutomatic();
        }
        private readonly ImageList icons = new() { ColorDepth=ColorDepth.Depth32Bit, ImageSize=new Size(20,20) };
        private readonly HashSet<string> loading = new(StringComparer.OrdinalIgnoreCase);
        public string[] Values { get; private set; }=[];
        public event Action? Changed;
        private readonly HashSet<string> folded=new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string,int> branch=new(StringComparer.OrdinalIgnoreCase);
        private ProcessLink[] lastGraph=[];
        internal HashSet<string> Independent=new(StringComparer.OrdinalIgnoreCase);
        internal string[] OtherRoutes=[];
        internal Ownership Links=new();
        internal HashSet<string> Pins=new(StringComparer.OrdinalIgnoreCase);
        internal Action<string[]>? RemoveRoutes;
        internal Action<string>? PinRoute;
        internal Action<string[]>? AppendRoutes;
        internal void Adopt(string file)
        {
            var owners=Neighbours(file).Where(x=>Values.Concat(OtherRoutes).Contains(x,StringComparer.OrdinalIgnoreCase)).ToArray();
            if(owners.Length==0)
            {
                var visited=new HashSet<string>(StringComparer.OrdinalIgnoreCase){file};
                var queue=new Queue<string>();queue.Enqueue(file);
                while(queue.Count>0 && owners.Length==0)
                {
                    var next=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    for(int i=queue.Count;i>0;i--)
                        foreach(var neighbour in Neighbours(queue.Dequeue()))
                            if(visited.Add(neighbour)){queue.Enqueue(neighbour);next.Add(neighbour);}
                    owners=next.Intersect(Values,StringComparer.OrdinalIgnoreCase).ToArray();
                }
            }
            if(owners.Length>0)Links.Add(file,owners);
            Fill(Values.Append(file));
        }
        internal IEnumerable<string> Neighbours(string file)
        {
            var cmp=StringComparer.OrdinalIgnoreCase;
            var index=lastGraph.DistinctBy(p=>p.Id).ToDictionary(p=>p.Id);
            foreach(var p in lastGraph)
                if(index.TryGetValue(p.Parent,out var up) && !cmp.Equals(p.Path,up.Path))
                {
                    if(cmp.Equals(file,p.Path))yield return up.Path;
                    if(cmp.Equals(file,up.Path))yield return p.Path;
                }
        }
        internal Dictionary<string,string> Parents=new(StringComparer.OrdinalIgnoreCase);

        private readonly Dictionary<string,int> depths=new(StringComparer.OrdinalIgnoreCase);
        private static bool Launcher(string path)=>Path.GetFileName(path).ToLowerInvariant() is
            "explorer.exe" or "cmd.exe" or "powershell.exe" or "pwsh.exe" or "conhost.exe" or "services.exe"
            or "svchost.exe" or "wininit.exe" or "winlogon.exe" or "runtimebroker.exe" or "startmenuexperiencehost.exe"
            or "shellexperiencehost.exe" or "userinit.exe" or "taskhostw.exe" or "taskmgr.exe" or "update.exe"
            or "applicationframehost.exe" or "dllhost.exe" or "rundll32.exe" or "windowsterminal.exe";
        internal static bool SameApplication(string a,string b)
        {
            if(Launcher(a) || Launcher(b))return false;
            var first=Path.GetDirectoryName(a);
            var second=Path.GetDirectoryName(b);
            if(string.IsNullOrEmpty(first)||string.IsNullOrEmpty(second))return false;
            if(first.Equals(second,StringComparison.OrdinalIgnoreCase))return true;
            return first.StartsWith(second+"\\",StringComparison.OrdinalIgnoreCase) ||
                second.StartsWith(first+"\\",StringComparison.OrdinalIgnoreCase);
        }
        private void DrawApplication(object? sender,DrawListViewItemEventArgs e)
        {
            var item=e.Item;
            var g=e.Graphics;
            var r=e.Bounds;
            var path=item.Name;
            bool suggested=item.Tag is string;
            using var back=new SolidBrush(item.Selected?ServerSelection:Surface);
            g.FillRectangle(back,r);
            int depth=Math.Min(5,depths.GetValueOrDefault(path));
            int x=r.Left+24+depth*18;
            int y=r.Top+r.Height/2;
            using var pen=new Pen(DashboardTheme.Border,1);
            if(depth>0) { g.DrawLine(pen,x-9,r.Top,x-9,y);g.DrawLine(pen,x-9,y,x,y); }
            void Caption(string label,int left,int width,Color color,TextFormatFlags align) =>
                TextRenderer.DrawText(g,label,Font,new Rectangle(left,r.Top,Math.Max(1,width),r.Height),color,
                    align|TextFormatFlags.NoPrefix|TextFormatFlags.EndEllipsis|TextFormatFlags.SingleLine|TextFormatFlags.VerticalCenter);
            if(branch.ContainsKey(path))Caption(folded.Contains(path)?"▸":"▾",x,22,Teal,TextFormatFlags.HorizontalCenter);
            x+=23;
            if(icons.Images.ContainsKey(path))icons.Draw(g,x,y-10,20,20,icons.Images.IndexOfKey(path));
            x+=26;
            Caption(item.Text,x,r.Right-x-39,suggested?Muted:DashboardTheme.Text,TextFormatFlags.Left);
            if(suggested)Caption("＋",r.Right-33,30,Teal,TextFormatFlags.HorizontalCenter);
            else
            {
                var state=item.Checked?System.Windows.Forms.VisualStyles.CheckBoxState.CheckedNormal:
                    System.Windows.Forms.VisualStyles.CheckBoxState.UncheckedNormal;
                var size=CheckBoxRenderer.GetGlyphSize(g,state);
                CheckBoxRenderer.DrawCheckBox(g,new Point(r.Left+3,y-size.Height/2),state);
            }
        }
        public void ShowChildren(ProcessLink[] graph)
        {
            var lookup=graph.DistinctBy(p=>p.Id).ToDictionary(p=>p.Id);
            graph=graph.Select(p=>lookup.TryGetValue(p.Parent,out var up) && SameApplication(p.Path,up.Path)
                && up.Born<=p.Born ? p : p with {Parent=-1}).ToArray();
            lastGraph=graph;
            depths.Clear();
            var cmp=StringComparer.OrdinalIgnoreCase;
            var chosen=Values.ToHashSet(cmp);
            var display=new HashSet<string>(chosen,cmp);
            var processes=graph.DistinctBy(p=>p.Id).ToDictionary(p=>p.Id);
            var parentPaths=Parents.Where(p=>SameApplication(p.Key,p.Value)).ToDictionary(p=>p.Key,p=>p.Value,cmp);
            var routes=chosen.Concat(OtherRoutes).ToHashSet(cmp);
            var edges=graph.Where(x=>processes.ContainsKey(x.Parent) && !cmp.Equals(x.Path,processes[x.Parent].Path))
                .Select(x=>(File:x.Path,Up:processes[x.Parent].Path))
                .Concat(parentPaths.Select(x=>(File:x.Key,Up:x.Value))).ToArray();
            foreach(var group in edges.GroupBy(e=>e.File,cmp))
                if(group.Select(e=>e.Up).Distinct(cmp).Skip(1).Any())Independent.Add(group.Key);
            foreach(var group in edges.Where(e=>routes.Contains(e.File)).GroupBy(e=>e.Up,cmp))
                if(!routes.Contains(group.Key) && group.Select(e=>e.File).Distinct(cmp).Skip(1).Any())Independent.Add(group.Key);
            if(!Links.Updating)foreach(var file in Links.Map.Keys.ToArray())
            {
                var neighbours=edges.Where(e=>cmp.Equals(e.File,file) || cmp.Equals(e.Up,file))
                    .Select(e=>cmp.Equals(e.File,file)?e.Up:e.File);
                Links.Add(file,neighbours.Where(x=>routes.Contains(x) && !Links.Map.ContainsKey(x)));
            }
            var checkedPaths=Items.OfType<ListViewItem>().Where(i=>i.Checked).Where(i=>i.Tag==null).Select(i=>i.Name).ToHashSet(cmp);
            foreach(var p in graph.Where(p=>chosen.Contains(p.Path)))
            {
                var visited=new HashSet<int>();
                var current=p;
                while(visited.Add(current.Id) && processes.TryGetValue(current.Parent,out var parent) && parent.Born<=current.Born)
                {
                    if(!cmp.Equals(current.Path,parent.Path))
                    {
                        parentPaths[current.Path]=parent.Path;
                        display.Add(parent.Path);
                    }
                    current=parent;
                }
            }
            foreach(var path in Values)
            {
                foreach(var (file,_) in Children(graph,path)) display.Add(file);
                var seen=new HashSet<string>(cmp);
                for(var file=path;seen.Add(file) && parentPaths.TryGetValue(file,out var up);file=up)
                    if(chosen.Contains(up))display.Add(up);
            }
            foreach(var p in graph)
                if(display.Contains(p.Path) && processes.TryGetValue(p.Parent,out var parent) && parent.Born<=p.Born &&
                    display.Contains(parent.Path) && !cmp.Equals(p.Path,parent.Path))parentPaths.TryAdd(p.Path,parent.Path);
            foreach(var path in parentPaths.Keys.ToArray())
                if(Independent.Contains(path) || Independent.Contains(parentPaths[path]))parentPaths.Remove(path);
            display.ExceptWith(OtherRoutes.Where(x=>!chosen.Contains(x)));
            foreach(var (file,owners) in Links.Map)
            {
                if(!chosen.Contains(file))continue;
                parentPaths.Remove(file);
                foreach(var up in owners)
                    if(parentPaths.TryGetValue(up,out var reverse) && cmp.Equals(reverse,file))parentPaths.Remove(up);
                if(owners.Length==1 && chosen.Contains(owners[0]))parentPaths[file]=owners[0];
            }
            var children=display.Where(x=>parentPaths.TryGetValue(x,out var up) && display.Contains(up)).ToLookup(x=>parentPaths[x],cmp);
            var done=new HashSet<string>(cmp);
            branch.Clear();
            void Draw(string path,int level,bool hidden)
            {
                if(!done.Add(path))return;
                bool selected=chosen.Contains(path);
                if(!hidden)
                {
                    depths[path]=level;
                    if(children.Contains(path)) branch[path]=level;
                    var item=Items.Add(path,Path.GetFileName(path)+(Links.Map.TryGetValue(path,out var deps)?(deps.Length>1?" · общее":""):Independent.Contains(path)?(selected?" · отдельно":" · общее"):""),icons.Images.IndexOfKey(path));
                    if(!selected) { item.Tag=path;item.ForeColor=Teal; }
                    else item.Checked=checkedPaths.Contains(path);
                    item.ToolTipText=path;
                }
                foreach(var child in children[path])Draw(child,level+1,hidden || folded.Contains(path));
            }
            BeginUpdate();
            try
            {
                Items.Clear();
                foreach(var root in display.Where(x=>!parentPaths.TryGetValue(x,out var up) || !display.Contains(up))) Draw(root,0,false);
                foreach(var path in Values) Draw(path,0,false);
                DrawAutomatic();
            }
            finally { EndUpdate(); }
            Parents=parentPaths;TreeChanged?.Invoke();
        }
        internal void ToggleBranch(string path)
        {
            if(!folded.Add(path))folded.Remove(path);
            ShowChildren(lastGraph);
        }
        protected override void OnMouseClick(MouseEventArgs e)
        {
            base.OnMouseClick(e);
            if(e.Button!=MouseButtons.Left || GetItemAt(e.X,e.Y) is not {} item)return;
            if(!OwnerDraw)return;
            if(item.Tag is string child && e.X>=item.Bounds.Right-38)Adopt(child);
            else if(e.X<item.Bounds.Left+24)
            {
                if(item.Tag is not string){item.Checked=!item.Checked;Invalidate(item.Bounds);}
            }
            else if(branch.ContainsKey(item.Name))ToggleBranch(item.Name);
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            if(OwnerDraw && FocusedItem is {} item)
            {
                if(e.KeyCode==Keys.Space && item.Tag is not string){item.Checked=!item.Checked;Invalidate(item.Bounds);e.SuppressKeyPress=true;return;}
                if(e.KeyCode==Keys.Enter && item.Tag is string child){Adopt(child);e.SuppressKeyPress=true;return;}
                if(e.KeyCode is Keys.Left or Keys.Right && branch.ContainsKey(item.Name))
                {
                    if(folded.Contains(item.Name)==(e.KeyCode==Keys.Right))ToggleBranch(item.Name);
                    e.SuppressKeyPress=true;return;
                }
            }
            base.OnKeyDown(e);
        }
        public RouteView(bool apps,bool tree=false)
        {
            this.apps=apps;
            Height=140;
            DoubleBuffered=true;
            View=View.Details;
            FullRowSelect=MultiSelect=CheckBoxes=ShowItemToolTips=true;
            HideSelection=false;
            BackColor=Surface;
            ForeColor=DashboardTheme.Text;
            BorderStyle=BorderStyle.None;
            HeaderStyle=ColumnHeaderStyle.None;
            Columns.Add("");
            if(tree)
            {
                CheckBoxes=false;
                icons.ImageSize=new Size(30,30);
                OwnerDraw=true;
                DrawItem+=DrawApplication;
            }
            if (apps) SmallImageList=icons;
            Resize+=(_,_)=>Columns[0].Width=Math.Max(50,ClientSize.Width-22);
            HandleCreated+=(_,_)=>BeginInvoke(LoadIcons);
            VisibleChanged+=(_,_)=>LoadIcons();
        }
        public void Fill(IEnumerable<string> source)
        {
            var values=source.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            Values=values;
            BeginUpdate();
            try
            {
                Items.Clear();
                foreach(var path in values)
                {
                    var item=Items.Add(path,apps ? Path.GetFileName(path) : path,icons.Images.IndexOfKey(path));
                    item.ToolTipText=path;
                }
            }
            finally { EndUpdate(); }
            DrawAutomatic();
            LoadIcons();
            Changed?.Invoke();
        }
        private async void LoadIcons()
        {
            if (!apps || Disposing || !Visible || !IsHandleCreated || IsDisposed) return;
            foreach(var path in Values)
            {
                if (!Visible || IsDisposed) return;
                if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") || !loading.Add(path)) continue;
                try
                {
                    using var icon=await Task.Run(()=>File.Exists(path) ? Icon.ExtractAssociatedIcon(path) : null);
                    if (IsDisposed || icon==null) continue;
                    if(Disposing || !IsHandleCreated) return;
                    using var bitmap=icon.ToBitmap();
                    icons.Images.Add(path,bitmap);
                    if (Items[path] is {} item) { item.ImageKey=path;Invalidate(item.Bounds); }
                }
                catch(Exception e) when(e is IOException or ArgumentException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or System.Runtime.InteropServices.ExternalException) { Debug.WriteLine(e.GetType().Name); }
            }
        }
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if(disposing) icons.Dispose();
        }
    }

    private RouteView RouteList(Fields f,string via,bool apps,string[] initial)
    {
        f.LabelLine(via,true);
        var bar=f.Add(new TableLayoutPanel { Height=38,ColumnCount=4,RowCount=1 });
        var list=f.Add(new RouteView(apps,apps) { AccessibleName=(apps?"Приложения ": "Адреса ")+via });
        list.Fill(initial);
        void ActionButton(string caption,float width,Action run)
        {
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,width));
            var button=PageButton(caption);
            button.Dock=DockStyle.Fill;
            button.Margin=new Padding(1);
            button.Font=new Font("Segoe UI",10);
            button.Click+=(_,_)=>run();
            bar.Controls.Add(button);
        }
        void Append(IEnumerable<string> items)
        {
            var add=items.ToArray();
            if(add.Length==0)return;
            if(list.AppendRoutes!=null)list.AppendRoutes(add);
            else list.Fill(list.Values.Concat(add));
        }
        ActionButton(apps?"Из запущенных":"Из активных",30,()=>Append(PickRoutes(apps,false,via)));
        ActionButton(apps?"Из системы":"Поиск",23,()=>
        {
            if(!apps) { Append(PickRoutes(false,true,via)); return; }
            using var dialog=new OpenFileDialog { Filter="Программы (*.exe)|*.exe",Multiselect=true,Title=via };
            if(dialog.ShowDialog(this)==DialogResult.OK) Append(dialog.FileNames);
        });
        ActionButton("Выделить все",27,list.ToggleAll);
        ActionButton("Удалить",20,()=>
        {
            var marked=list.Items.Cast<ListViewItem>().Where(i=>i.Checked).ToArray();
            var chosen=marked.Length>0 ? marked : list.SelectedItems.Cast<ListViewItem>().ToArray();
            var automatic=chosen.Select(i=>i.Tag).OfType<RouteView.AutoRow>().ToArray();
            if(automatic.Length>0){list.Removed.AddRange(automatic);list.DrawAutomatic();}
            var remove=chosen.Where(i=>i.Tag==null).Select(i=>i.Name).ToArray();
            if(remove.Length>0)
            {
                if(list.RemoveRoutes!=null)list.RemoveRoutes(remove);
                else list.Fill(list.Values.Except(remove,StringComparer.OrdinalIgnoreCase));
            }
        });
        bar.Resize+=(_,_)=>bar.Height=bar.Width<510 ? 64 : 38;
        return list;
    }

    private static IEnumerable<(string File,int Level)> Children(ProcessLink[] graph,string path)
    {
        var byParent=graph.ToLookup(p=>p.Parent);
        var visited=new HashSet<int>();
        var pending=new Queue<(ProcessLink Process,int Level)>();
        foreach(var root in graph.Where(p=>p.Path.Equals(path,StringComparison.OrdinalIgnoreCase))) pending.Enqueue((root,0));
        while(pending.TryDequeue(out var pair))
        {
            var (p,level)=pair;
            if(!visited.Add(p.Id)) continue;
            if(level>0) yield return (p.Path,level);
            foreach(var child in byParent[p.Id].Where(x=>x.Born>=p.Born)) pending.Enqueue((child,level+1));
        }
    }

    private ProcessLink[] cachedProcessGraph=[];
    private async Task PrimeProcessGraph()
    {
        try
        {
            using var timeout=new CancellationTokenSource(8000);
            var snapshot=await ProcessLinksAsync(timeout.Token);
            if(!closing && cachedProcessGraph.Length==0)cachedProcessGraph=snapshot;
        }
        catch(Exception ex){Debug.WriteLine(ex.GetType().Name);}
    }
    private void WatchDependencies(Fields fields,RouteView direct,RouteView proxy)
    {
        ProcessLink[] graph=cachedProcessGraph;
        bool running=false;
        void RenderLinks()
        {
            direct.OtherRoutes=proxy.Values;proxy.OtherRoutes=direct.Values;
            direct.ShowChildren(graph);proxy.ShowChildren(graph);
        }
        var stop=new CancellationTokenSource();
        fields.Disposed+=(_,_)=>{ stop.Cancel();stop.Dispose(); };
        async void RefreshLinks()
        {
            if(running || direct.IsDisposed || !fields.Visible || fields.FindForm() is MainForm { preview:true })return;
            running=true;
            try
            {
                var snapshot=await ProcessLinksAsync(stop.Token);
                if(snapshot.Length==0 || snapshot.SequenceEqual(graph))return;
                cachedProcessGraph=graph=snapshot;
                if(!fields.IsDisposed && !direct.IsDisposed && !proxy.IsDisposed) RenderLinks();
            }
            catch(Exception e) { Debug.WriteLine(e.GetType().Name); }
            finally { running=false; }
        }
        if(graph.Length>0)RenderLinks();
        fields.VisibleChanged+=(_,_)=>RefreshLinks();
        direct.Changed+=RenderLinks;
        proxy.Changed+=RenderLinks;
        var timer=new System.Windows.Forms.Timer{Interval=5000};
        timer.Tick+=(_,_)=>{if(fields.Controls["RoutingTrees"]?.Visible==true)RefreshLinks();};
        fields.Disposed+=(_,_)=>timer.Dispose();
        timer.Start();
    }

    private static readonly HttpClient searchClient=new(){Timeout=TimeSpan.FromSeconds(9),MaxResponseContentBufferSize=512000};
    internal static async Task VerifyRouteSources()
    {
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(35));
        Console.WriteLine("Domain tabs: "+(await CaptionDomains(limit.Token)).Count());
        var results=await SearchWeb("nexus mods",limit.Token);
        Console.WriteLine("Nexus found: "+results.Contains("nexusmods.com"));
        var graph=await ProcessLinksAsync(limit.Token);
        Console.WriteLine("Own process visible: "+graph.Any(p=>p.Id==Environment.ProcessId));
        var names=await ActiveNames(limit.Token);
        Console.WriteLine("Active domains: "+names.Length);
        if(!results.Contains("nexusmods.com") || !graph.Any(p=>p.Id==Environment.ProcessId))
            throw new InvalidOperationException("Failed lookup");
    }
    internal static async Task<string[]> SearchWeb(string query,CancellationToken token)
    {
        var xml=await searchClient.GetStringAsync("https://www.bing.com/search?format=rss&q="+Uri.EscapeDataString(query),token);
        var doc=XDocument.Parse(xml);
        return doc.Descendants("item").Select(i=>(string?)i.Element("link"))
            .Select(link=>Uri.TryCreate(link,UriKind.Absolute,out var u) && u.Scheme is "http" or "https" ? u.IdnHost : "")
            .Where(host=>host.Contains('.')).Select(host=>host.StartsWith("www.") ? host[4..] : host)
            .Distinct().Take(12).ToArray();
    }
    private static async Task<string[]> CaptionDomains(CancellationToken token)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(3000);
        try{return await VisibleTabsAsync(limit.Token);}
        catch(Exception){return [];}
    }

    private static async Task<string[]> ActiveNames(CancellationToken token)
    {
        var graph=await ProcessLinksAsync(token);
        var own=graph.Where(p=>Path.GetFileName(p.Path).Equals("Seeker.Desktop.exe",StringComparison.OrdinalIgnoreCase)).Select(p=>p.Id).ToHashSet();
        own.Add(Environment.ProcessId);
        while(true)
        {
            var before=own.Count;
            foreach(var child in graph.Where(c=>own.Contains(c.Parent))) own.Add(child.Id);
            if(own.Count==before) break;
        }
        var snapshot=await new WindowsNetworkObserver().CaptureAsync(token);
        if(!snapshot.DnsAvailable || !snapshot.TcpAvailable) throw new IOException();
        var active=snapshot with { Tcp=snapshot.Tcp.Where(t=>(t.State is "Established" or "5") && !own.Contains(t.OwningProcess)).ToArray() };
        return FindCandidates(active).Select(c=>c.Host).Where(h=>h.Contains('.')).Distinct().Order().ToArray();
    }

    private static void AliasControls(Fields fields,TextBox separate,RouteView direct,RouteView proxy)
    {
        var refresh=fields.Add(PageButton("Показать связи CNAME из DNS"));
        var result=fields.Add(new ListBox { Height=100,SelectionMode=SelectionMode.MultiExtended,HorizontalScrollbar=true,
            BackColor=Surface,ForeColor=DashboardTheme.Text,IntegralHeight=false,Name="AliasPreview" });
        var exclude=fields.Add(PageButton("Не объединять отмеченные имена"));
        var stop=new CancellationTokenSource();
        fields.Disposed+=(_,_)=>{stop.Cancel();stop.Dispose();};
        refresh.Click+=async (_,_)=>{
            refresh.Enabled=false;
            result.Items.Clear();
            try
            {
                var snapshot=await new WindowsNetworkObserver().CaptureAsync(stop.Token);
                if(fields.IsDisposed)return;
                var configured=direct.Values.Concat(proxy.Values).ToArray();
                var pairs=AliasPairs(snapshot).Distinct().Where(x=>configured.Any(h=>x.Owner==h || x.Target==h ||
                    x.Owner.EndsWith("."+h,StringComparison.OrdinalIgnoreCase) || x.Target.EndsWith("."+h,StringComparison.OrdinalIgnoreCase)));
                foreach(var pair in pairs) result.Items.Add(pair.Owner+" → "+pair.Target);
                if(result.Items.Count==0) result.Items.Add("Связей для этих адресов в кеше нет");
            }
            catch(Exception) { if(!fields.IsDisposed) result.Items.Add("Кеш DNS недоступен"); }
            finally { if(!fields.IsDisposed) refresh.Enabled=true; }
        };
        exclude.Click+=(_,_)=>{
            var pairs=result.SelectedItems.Cast<string>().Where(x=>x.Contains(" → ")).Select(x=>x.Replace(" → "," "));
            separate.Lines=Lines(separate).Concat(pairs).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        };
    }

    private static string[] RunningApps()
    {
        var paths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var p in Process.GetProcesses())
        using(p)
        {
            try { if(p.MainModule?.FileName is string path && path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)) paths.Add(path); }
            catch(Exception e) when(e is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException or UnauthorizedAccessException) {}
        }
        return paths.OrderBy(p=>Path.GetFileName(p),StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private string[] PickRoutes(bool apps,bool search,string via)
    {
        using var dialog=new Form { Text=via+" · "+(apps?"Запущенные программы":search?"Поиск сайта":"Активные сайты"),
            StartPosition=FormStartPosition.CenterParent,Size=new Size(520,510),MinimumSize=new Size(380,330),
            BackColor=Background,ForeColor=DashboardTheme.Text,Font=Font,Padding=new Padding(12),ShowInTaskbar=false };
        var query=new TextBox { Dock=DockStyle.Top,PlaceholderText=apps?"Имя или путь":search?"Название сайта или адрес":"Фильтр по домену",
            BackColor=Surface,ForeColor=DashboardTheme.Text };
        var info=new Label { Dock=DockStyle.Top,Height=72,ForeColor=Muted,Text="Получаем список…" };
        var view=new RouteView(apps) { Dock=DockStyle.Fill };
        var footer=new FlowLayoutPanel { Dock=DockStyle.Bottom,Height=45,FlowDirection=FlowDirection.RightToLeft };
        var add=PageButton("Добавить",true);
        var cancel=PageButton("Отмена");
        cancel.DialogResult=DialogResult.Cancel;
        footer.Controls.AddRange([cancel,add]);
        dialog.Controls.AddRange([view,info,query,footer]);
        dialog.CancelButton=cancel;
        dialog.AcceptButton=add;
        using var stop=new CancellationTokenSource();
        string[] source=[],result=[];
        var marked=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool changing=false;
        view.ItemChecked+=(_,e)=>{ if(!changing) { if(e.Item.Checked) marked.Add(e.Item.Name); else marked.Remove(e.Item.Name); } };
        void Filter()
        {
            var term=query.Text.Trim();
            IEnumerable<string> found=source.Where(x=>x.Contains(term,StringComparison.OrdinalIgnoreCase));
            if(search && term.Length>0 && !term.Contains(' ') && Uri.TryCreate(term.Contains("://")?term:"https://"+term,UriKind.Absolute,out var url)
                && url.Scheme is "http" or "https" && (url.Host.Contains('.') || url.Host.Contains(':')) && url.UserInfo=="")
            {
                try { found=found.Prepend(RoutingHost.Normalize(url.IdnHost)); }
                catch(ArgumentException) {}
            }
            changing=true;
            view.Fill(found);
            foreach(ListViewItem item in view.Items) item.Checked=marked.Contains(item.Name);
            changing=false;
            if(view.Items.Count==1) view.Items[0].Selected=true;
        }
        var find=PageButton("Найти");
        if(search)
        {
            info.Text="Введите адрес или нажмите «Найти» для поиска по названию через Bing.";
            find.Dock=DockStyle.Top;
            dialog.Controls.Add(find);
            dialog.Controls.SetChildIndex(find,1);
            dialog.AcceptButton=find;
        }
        query.TextChanged+=(_,_)=>{ if(search) { source=[]; marked.Clear(); } Filter(); };
        find.Click+=async (_,_)=>{
            string term=query.Text.Trim();
            if(term.Length==0)return;
            source=[];
            Filter();
            if(view.Items.Count>0 && !term.Contains(' ')) { add.PerformClick();return; }
            if(term.Contains("://") || term.IndexOfAny(['@','/','?','#'])>=0)
            { info.Text="Проверьте адрес.";return; }
            info.Text="Поиск через Bing…";
            find.Enabled=false;
            try
            {
                var response=await SearchWeb(term,stop.Token);
                if(dialog.IsDisposed || query.Text.Trim()!=term)return;
                source=response;
                changing=true;
                view.Fill(source);
                if(source.Length>0)view.Items[0].Selected=true;
                changing=false;
                info.Text=source.Length==0?"Нет результатов. Введите адрес вручную.":"Проверьте и отметьте нужные домены.";
            }
            catch(Exception) { if(!dialog.IsDisposed) info.Text="Поиск недоступен. Можно ввести адрес вручную."; }
            finally { if(!dialog.IsDisposed) find.Enabled=true; }
        };
        dialog.Shown+=async (_,_)=>{
            if(search)return;
            try
            {
                if(apps) source=await Task.Run(RunningApps);
                else
                {
                    var captionsTask=CaptionDomains(stop.Token);
                    var recent=systemTun?.RecentDomains ?? [];
                    try { source=await ActiveNames(stop.Token); }
                    catch(Exception) { source=[]; }
                    if(stop.IsCancellationRequested)return;
                    var captions=await captionsTask;
                    if(stop.IsCancellationRequested)return;
                    var names=captions;
                    source=names.Concat(recent).Concat(connection?.ActiveHosts??[]).Concat(source)
                        .Where(h=>!h.StartsWith("www.") || !names.Contains(h[4..],StringComparer.OrdinalIgnoreCase))
                        .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                    if(names.Length>0) info.Text=$"Сначала открытые вкладки ({names.Length}), затем недавние обращения TUN и программ. Домен показан один раз.";
                }
                if(stop.IsCancellationRequested)return;

                if(info.Text=="Получаем список…")info.Text=apps?"Отметьте программы. Путь виден при наведении.":source.Length==0?
                    "Для открытых TCP-соединений не нашлось доменов в кеше DNS.":
                    "Домены TUN за 5 минут, открытые HTTPS-туннели и совпадения TCP с DNS. Включены обращения приложений.";
                Filter();
            }
            catch(Exception) { if(!stop.IsCancellationRequested) info.Text="Не удалось получить список Windows."; }
        };
        add.Click+=(_,_)=>{
            result=marked.Count>0 ? marked.ToArray() : view.SelectedItems.Cast<ListViewItem>().Select(i=>i.Name).ToArray();
            if(result.Length>0) dialog.DialogResult=DialogResult.OK;
            else info.Text="Отметьте записи для добавления.";
        };
        view.DoubleClick+=(_,_)=>add.PerformClick();
        var ok=dialog.ShowDialog(this)==DialogResult.OK;
        stop.Cancel();
        return ok ? result : [];
    }
}
