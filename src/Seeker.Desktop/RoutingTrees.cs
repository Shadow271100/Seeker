using static Seeker.Desktop.DashboardTheme;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private sealed record DisplayGroup;
    private void DisposeAfterClose(ContextMenuStrip menu)
    {
        menu.Closed+=(_,_)=>{
            if(IsHandleCreated && !IsDisposed)BeginInvoke(new Action(menu.Dispose));
        };
    }
    private Action RoutingTrees(Fields fields,RouteView[] lists,LearnedRoutes book,TextBox related)
    {
        var grid=fields.Add(new TableLayoutPanel{Name="RoutingTrees",Height=630,ColumnCount=2,RowCount=5});
        foreach(var w in new[]{50,50})grid.ColumnStyles.Add(new(SizeType.Percent,w));
        foreach(int h in new[]{32,257,42,257,38})grid.RowStyles.Add(new(SizeType.Absolute,h));
        TreeView Tree(bool checks)=>new(){BackColor=Surface,ForeColor=DashboardTheme.Text,CheckBoxes=checks,
            BorderStyle=BorderStyle.None,LineColor=Muted,ShowNodeToolTips=true,HideSelection=false,
            Font=new Font("Segoe UI",10),ItemHeight=25,Margin=new Padding(5),Dock=DockStyle.Fill};
        var trees=lists.Select(_=>Tree(true)).ToArray();
        fields.LabelLine("Связь",true);
        var flip=fields.Add(PageButton("Группировать по приложениям"));
        var links=fields.Add(Tree(false));links.Dock=DockStyle.None;links.Height=210;
        bool byApp=false;
        var cmp=StringComparer.OrdinalIgnoreCase;
        IEnumerable<TreeNode> Walk(TreeNodeCollection nodes)
        {
            foreach(TreeNode node in nodes){yield return node;foreach(var sub in Walk(node.Nodes))yield return sub;}
        }
        var fingerprints=new Dictionary<TreeView,string>();
        void Rebuild(TreeView tree,Action<TreeNodeCollection> draw)
        {
            // Build off-screen. A revision elsewhere must not invalidate this view.
            var model=new TreeNode();
            draw(model.Nodes);
            var old=Walk(tree.Nodes).DistinctBy(x=>x.Name,cmp).ToDictionary(x=>x.Name,x=>(x.Checked,x.IsExpanded),cmp);
            var top=tree.TopNode;
            var selection=tree.SelectedNode;
            bool updating=false;
            void Touch(){if(!updating){tree.BeginUpdate();updating=true;}}
            void Sync(TreeNodeCollection live,TreeNodeCollection desired)
            {
                var wanted=desired.Cast<TreeNode>().Select(n=>n.Name).ToHashSet(cmp);
                for(int i=live.Count-1;i>=0;i--)
                    if(!wanted.Contains(live[i].Name)){Touch();live.RemoveAt(i);}
                var existing=live.Cast<TreeNode>().DistinctBy(n=>n.Name,cmp).ToDictionary(n=>n.Name,cmp);
                foreach(TreeNode row in desired)
                {
                    bool added=!existing.TryGetValue(row.Name,out var node);
                    if(node==null)
                    {
                        Touch();
                        node=live.Add(row.Name,row.Text);
                        if(old.TryGetValue(row.Name,out var state))node.Checked=state.Checked;
                    }
                    if(node.Text!=row.Text){Touch();node.Text=row.Text;}
                    if(node.ToolTipText!=row.ToolTipText)node.ToolTipText=row.ToolTipText;
                    if(node.ForeColor!=row.ForeColor){Touch();node.ForeColor=row.ForeColor;}
                    node.Tag=row.Tag;
                    if(row.Nodes.Count+node.Nodes.Count>0)Sync(node.Nodes,row.Nodes);
                    if(added && old.TryGetValue(row.Name,out var before) && before.IsExpanded)node.Expand();
                }
            }
            try
            {
                Sync(tree.Nodes,model.Nodes);
                if(updating && selection!=null && selection.TreeView==null)
                    tree.SelectedNode=tree.Nodes.Find(selection.Name,true).FirstOrDefault();
                if(updating && top!=null && tree.TopNode!=top && tree.Nodes.Find(top.Name,true).FirstOrDefault() is {} first && first.IsVisible)
                    tree.TopNode=first;
            }
            finally{if(updating)tree.EndUpdate();}
        }
        void Connections()=>Rebuild(links,roots=>{
            var pairs=book.ApplicationLinks().Select(x=>byApp?(x.App,x.Host):(x.Host,x.App));
            foreach(var group in pairs.GroupBy(x=>x.Item1).OrderBy(g=>g.Key))
            {
                var root=roots.Add(group.Key,Path.GetFileName(group.Key));
                root.ToolTipText=group.Key;
                foreach(var (_,value) in group)root.Nodes.Add(group.Key+"|"+value,Path.GetFileName(value)).ToolTipText=value;
            }
        });
        flip.Click+=(_,_)=>{byApp=!byApp;flip.Text=byApp?"Группировать по адресам":"Группировать по приложениям";Connections();};
        var stableParents=new Dictionary<string,string>(cmp);
        void Draw(int i)
        {
            var list=lists[i];var tree=trees[i];bool app=i<2;
            var snapshot=string.Join("\n",list.Values.Concat(lists[i^1].Values).Concat(list.Items.Cast<ListViewItem>().Select(x=>x.Name+x.Text))
                .Concat(list.Graph.Select(x=>x.Path+"|"+x.Parent+"|"+x.Id))
                .Concat(list.PinnedEndpoints.Select(x=>x.Caption)).Concat(list.Removed.Select(x=>x.Value)))+
                related.Text+"|"+book.Revision+"|"+book.DependencyVersion;
            if(fingerprints.GetValueOrDefault(tree)==snapshot)return;
            fingerprints[tree]=snapshot;
            Rebuild(tree,output=>{
                var nodes=new Dictionary<string,TreeNode>(cmp);
                var parents=new Dictionary<string,string>(cmp);
                var opposite=lists[i^1].Values.ToHashSet(cmp);
                TreeNode Add(string key,string label,object? tag=null)
                {
                    if(nodes.TryGetValue(key,out var old))return old;
                    var node=new TreeNode(label){Name=key,Tag=tag,ToolTipText=key};
                    nodes[key]=node;return node;
                }
                foreach(var name in list.Values)Add(name,Path.GetFileName(name));
                foreach(var row in (list.Automatic?.Invoke()??[]).Where(x=>!list.Removed.Any(y=>y.Value==x.Value && y.Route?.Port==x.Route?.Port && y.Route?.Udp==x.Route?.Udp))
                    .Concat(list.PinnedEndpoints.Select(x=>new RouteView.AutoRow(x.Host,x))))
                {
                    var r=row.Route;
                    var key=r is {Web:false}?r.Caption:row.Value;
                    var node=Add(key,Path.GetFileName(key)+(r?.Pinned==true?"":r?.ForecastParent!=null?" · Прогноз":" · Авто"),row);
                    if((app?book.ProgramReason(key):r?.Reason) is {} reason)node.ToolTipText=key+Environment.NewLine+reason;
                    if(r is {Web:false})
                    {
                        string kind=r.Udp?"UDP":"TCP";
                        Add("@"+kind,kind,new DisplayGroup()).ForeColor=Muted;
                        parents[key]="@"+kind;
                    }
                    if(r?.Pinned!=true)node.ForeColor=Teal;
                    if(r?.ForecastParent is {} parent)parents[key]=parent;
                }
                foreach(var (child,owners) in list.Links.Map)
                    if(owners.Length==1)parents.TryAdd(child,owners[0]);
                if(app)
                {
                    foreach(var p in book.DisplayParents())stableParents[p.Key]=p.Value;
                    foreach(var p in list.Parents)parents[p.Key]=p.Value;
                    var graph=list.Graph.DistinctBy(x=>x.Id).ToDictionary(x=>x.Id);
                    foreach(var x in graph.Values)
                        if(graph.TryGetValue(x.Parent,out var up) && up.Born<=x.Born && RouteView.SameApplication(x.Path,up.Path)
                            && !list.Independent.Contains(x.Path) && !cmp.Equals(x.Path,up.Path))parents.TryAdd(x.Path,up.Path);
                    foreach(var pair in parents)stableParents[pair.Key]=pair.Value;
                    foreach(var pair in stableParents)
                        if(!list.Independent.Contains(pair.Key))parents.TryAdd(pair.Key,pair.Value);
                    foreach(var child in nodes.Keys.ToArray())
                        for(var path=child;parents.TryGetValue(path,out var parent) && !nodes.ContainsKey(parent) && !opposite.Contains(parent);path=parent)
                            Add(parent,Path.GetFileName(parent)+" · группа",parent).ForeColor=Muted;
                    foreach(var item in list.Items.Cast<ListViewItem>().Where(x=>x.Tag is string && !opposite.Contains(x.Name)))
                        Add(item.Name,item.Text,item.Name).ForeColor=Muted;
                }
                else
                {
                    foreach(var pair in Lines(related).Select(SplitPair).Where(x=>x.Length==2))
                    {
                        var root=nodes.ContainsKey(pair[0])?pair[0]:pair[1];
                        var leaf=root==pair[0]?pair[1]:pair[0];
                        if(nodes.ContainsKey(root) && !opposite.Contains(leaf))
                        {Add(leaf,leaf);parents.TryAdd(leaf,root);}
                    }
                    foreach(var host in nodes.Keys.Where(x=>!x.StartsWith("@") && !parents.GetValueOrDefault(x,"").StartsWith("@")).ToArray())
                    {
                        var roots=book.SitesUsing(host).Where(nodes.ContainsKey).Distinct(cmp).ToArray();
                        if(roots.Length==1)parents.TryAdd(host,roots[0]);
                        if(roots.Length>1 && !parents.ContainsKey(host))
                        {
                            const string shared="@shared";
                            Add(shared,"Общие ресурсы",new DisplayGroup()).ForeColor=Muted;
                            parents[host]=shared;
                            nodes[host].ToolTipText+=Environment.NewLine+"Используют "+string.Join(", ",roots.Order());
                        }
                    }
                    foreach(var node in nodes.Values)
                        if(node.Tag is RouteView.AutoRow {Route:{Web:false} endpoint})
                        {
                            if(nodes.ContainsKey(endpoint.Host))parents[node.Name]=endpoint.Host;
                            else if(book.SitesUsing(endpoint.Host).Where(nodes.ContainsKey).Distinct(cmp).ToArray() is [var owner])
                                parents[node.Name]=owner;
                        }
                    // DNS and matching server labels are display hints only. Never widen a route.
                    var hosts=nodes.Keys.Where(x=>Uri.CheckHostName(x)==UriHostNameType.Dns && x.Contains('.')).ToArray();
                    var domains=hosts.Select(x=>(Host:x,Suffix:x.StartsWith("www.")?x[4..]:x))
                        .Where(x=>x.Suffix.Contains('.')).OrderByDescending(x=>x.Suffix.Length).ToArray();
                    foreach(var host in hosts)
                    {
                        var root=domains.FirstOrDefault(x=>x.Host!=host && host.EndsWith("."+x.Suffix,StringComparison.OrdinalIgnoreCase));
                        if(root.Host!=null && !parents.ContainsKey(host))parents[host]=root.Host;
                    }
                    // Group unowned siblings by the exact DNS suffix, never an IP or a TLD.
                    foreach(var siblings in hosts.Where(h=>!parents.TryGetValue(h,out var root) || !nodes.ContainsKey(root))
                        .GroupBy(h=>h[(h.IndexOf('.')+1)..],cmp))
                    {
                        var suffix=siblings.Key;
                        if(!suffix.Contains('.') || siblings.Count()<2 || nodes.ContainsKey(suffix) ||
                            siblings.Contains("www."+suffix,cmp) || suffix.Split('.') is [{Length:<=3},{Length:2}])continue;
                        var folder="@dns:"+suffix;
                        Add(folder,suffix,new DisplayGroup()).ForeColor=Muted;
                        foreach(var host in siblings)parents[host]=folder;
                    }
                    foreach(var folder in new[]{"@TCP","@UDP"})
                        if(!parents.ContainsValue(folder))nodes.Remove(folder);
                    foreach(var group in nodes.Values.Where(x=>x.Tag is DisplayGroup))
                        group.Text+=" ("+parents.Values.Count(v=>v==group.Name)+")";
                }
                foreach(var (key,node) in nodes)
                {
                    if(parents.TryGetValue(key,out var parent) && nodes.TryGetValue(parent,out var up))
                    {
                        var cursor=up;
                        while(cursor.Parent!=null)cursor=cursor.Parent;
                        if(cursor!=node){up.Nodes.Add(node);continue;}
                    }
                    output.Add(node);
                }
            });
        }
        void RefreshAll(){for(int i=0;i<4;i++)Draw(i);Connections();}
        void Change(int i,bool move)
        {
            var source=lists[i];var dest=lists[i^1];
            var selected=Walk(trees[i].Nodes).Where(x=>x.Checked).ToArray();
            if(selected.Length==0)return;
            var names=new List<string>();
            foreach(var node in selected)
            {
                node.Checked=false;
                if(node.Tag is DisplayGroup)continue;
                if(node.Tag is RouteView.AutoRow row)
                {
                    source.Removed.Add(row);
                    if(row.Route is {Web:false} r)
                    {
                        source.PinnedEndpoints.Remove(r);
                        if(move)dest.PinnedEndpoints.Add(r with {Proxy=(i%2==0),Pinned=true});
                        continue;
                    }
                }
                names.Add(node.Name);
            }
            if(names.Count>0)
            {
                var kept=Lines(related).Select(SplitPair).Where(x=>x.Length==2 && names.Contains(x[0],cmp) && names.Contains(x[1],cmp))
                    .Select(x=>string.Join(" ",x)).ToArray();
                source.RemoveRoutes!(names.ToArray());
                if(move)
                {
                    if(i>=2 && kept.Length>0)related.Lines=Lines(related).Concat(kept).Distinct().ToArray();
                    dest.Fill(dest.Values.Concat(names));
                }
            }
            RefreshAll();
        }
        for(int index=0;index<4;index++)
        {
            int i=index;var tree=trees[i];
            tree.AccessibleName=lists[i].AccessibleName+" · дерево";
            tree.NodeMouseClick+=(_,e)=>{
                if(e.Button!=MouseButtons.Right || e.Node?.Tag is not string path)return;
                var menu=new ContextMenuStrip();
                menu.Items.Add("Добавить вручную",null,(_,_)=>lists[i].AppendRoutes!([path]));
                DisposeAfterClose(menu);menu.Show(tree,e.Location);
            };
            tree.AfterCheck+=(_,e)=>{if(e.Action!=TreeViewAction.Unknown && e.Node!=null)
                foreach(var child in Walk(e.Node.Nodes))child.Checked=e.Node.Checked;};
            lists[i].Changed+=RefreshAll;
            lists[i].TreeChanged=()=>Draw(i);
            grid.Controls.Add(tree,i/2,i%2==0?1:3);
        }
        for(int column=0;column<2;column++)
        {
            int a=column*2;bool apps=a==0;
            grid.Controls.Add(new Label{Text=(apps?"Приложения":"Адреса")+"  ·  Direct",ForeColor=Teal,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft},column,0);
            void Bar(int row,params (string Name,Action Run)[] actions)
            {
                var bar=new TableLayoutPanel{Dock=DockStyle.Fill,Margin=Padding.Empty,ColumnCount=actions.Length,RowCount=1};
                grid.Controls.Add(bar,a/2,row);
                foreach(var action in actions)
                {
                    bar.ColumnStyles.Add(new(SizeType.Percent,100f/actions.Length));
                    var b=PageButton(action.Name);b.Font=new Font("Segoe UI",10);b.Dock=DockStyle.Fill;b.Margin=new Padding(2);
                    if(row==4)
                    {
                        b.AccessibleName=action.Name;
                        tips.SetToolTip(b,action.Name);
                        b.Text=action.Name switch {"Из запущенных" or "Из активных"=>"\uE710","Из файла"=>"\uE8E5","Поиск"=>"\uE721","Выделить все"=>"\uE8B3",_=>"\uE74D"};
                        b.Font=new Font("Segoe MDL2 Assets",12);
                        b.FlatAppearance.BorderSize=0;
                    }
                    b.Click+=(_,_)=>action.Run();bar.Controls.Add(b);
                }
            }
            void Choose(Action<int> action)
            {
                var menu=new ContextMenuStrip();
                menu.Items.Add("Direct",null,(_,_)=>action(a));
                menu.Items.Add("Proxy",null,(_,_)=>action(a+1));
                DisposeAfterClose(menu);menu.Show(Cursor.Position);
            }
            void Add(int i,bool search)
            {
                string via=i==a?"Direct":"Proxy";
                if(apps && search)
                {
                    using var file=new OpenFileDialog{Filter="Программы (*.exe)|*.exe",Multiselect=true,Title=via};
                    if(file.ShowDialog(this)==DialogResult.OK)lists[i].AppendRoutes!(file.FileNames);
                }
                else lists[i].AppendRoutes!(PickRoutes(apps,search,via).ToArray());
            }
            Bar(2,("↑ Direct",()=>Change(a+1,true)),("↓ Proxy",()=>Change(a,true)));
            Bar(4,(apps?"Из запущенных":"Из активных",()=>Choose(i=>Add(i,false))),(apps?"Из файла":"Поиск",()=>Choose(i=>Add(i,true))),("Выделить все",()=>Choose(i=>{
                var rows=Walk(trees[i].Nodes).ToArray();bool mark=rows.Any(x=>!x.Checked);
                foreach(var row in rows)row.Checked=mark;
            })),("Удалить",()=>{Change(a,false);Change(a+1,false);}));
        }
        grid.VisibleChanged+=(_,_)=>{if(grid.Visible)RefreshAll();};
        RefreshAll();return RefreshAll;
    }
}
