namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private sealed class Ownership(Dictionary<string,string[]>? saved=null)
    {
        private static readonly StringComparer Cmp=StringComparer.OrdinalIgnoreCase;
        public bool Updating;
        public readonly Dictionary<string,string[]> Map=new(saved??[],Cmp);
        public Dictionary<string,string[]>? Export()=>Map.Count==0?null:new(Map,Cmp);
        public bool DependsOn(string owner,string file)
        {
            var queue=new Queue<string>();queue.Enqueue(owner);
            var seen=new HashSet<string>(Cmp);
            while(queue.TryDequeue(out var current))
            {
                if(Cmp.Equals(current,file))return true;
                if(seen.Add(current) && Map.TryGetValue(current,out var more))
                    foreach(var next in more)queue.Enqueue(next);
            }
            return false;
        }
        public void Add(string file,IEnumerable<string> owners)
        {
            var next=Map.GetValueOrDefault(file,[]).Concat(owners).Where(x=>!DependsOn(x,file)).Distinct(Cmp).ToArray();
            if(next.Length>0)Map[file]=next;
        }
        public void Remove(IEnumerable<string> paths,List<string> direct,List<string> proxy,List<string>? pairs)
        {
            var deleted=paths.ToHashSet(Cmp);
            bool more;
            do
            {
                more=false;
                foreach(var (file,owners) in Map.ToArray())
                {
                    if(deleted.Contains(file)){Map.Remove(file);continue;}
                    var left=owners.Where(x=>!deleted.Contains(x)).ToArray();
                    if(left.Length==owners.Length)continue;
                    if(left.Length==0){deleted.Add(file);Map.Remove(file);more=true;}
                    else Map[file]=left;
                }
            }while(more);
            direct.RemoveAll(deleted.Contains);proxy.RemoveAll(deleted.Contains);
            pairs?.RemoveAll(line=>SplitPair(line).Any(deleted.Contains));
            // Resolve chains from their surviving roots, including a change of route.
            var pending=Map.Where(x=>x.Value.Length==1).Select(x=>x.Key).ToHashSet(Cmp);
            while(pending.Count>0)
            {
                var ready=pending.Where(x=>!pending.Contains(Map[x][0])).ToArray();
                if(ready.Length==0)break;
                foreach(var file in ready)
                {
                    pending.Remove(file);
                    var owner=Map[file][0];
                    var target=direct.Contains(owner,Cmp)?direct:proxy.Contains(owner,Cmp)?proxy:null;
                    if(target==null)continue;
                    if(pairs!=null)
                    {
                        direct.RemoveAll(x=>Cmp.Equals(x,file));proxy.RemoveAll(x=>Cmp.Equals(x,file));
                        pairs.Add(owner+" "+file);Map.Remove(file);
                    }
                    else if(!target.Contains(file,Cmp))
                    {
                        (target==proxy?direct:proxy).RemoveAll(x=>Cmp.Equals(x,file));
                        target.Add(file);
                    }
                }
            }
        }
    }

    private static void ConfigureOwnership(RouteView direct,RouteView proxy,Ownership links,TextBox? related=null)
    {
        var cmp=StringComparer.OrdinalIgnoreCase;
        direct.Links=proxy.Links=links;
        foreach(var list in new[]{direct,proxy})
        {
            var other=list==direct?proxy:direct;
            list.RemoveRoutes=paths=>{
                var d=direct.Values.ToList();var p=proxy.Values.ToList();
                var pairs=related==null?null:Lines(related).ToList();
                links.Remove(paths,d,p,pairs);
                if(related!=null)related.Lines=pairs!.ToArray();
                foreach(var path in paths){list.Independent.Remove(path);list.Pins.Remove(path);}
                links.Updating=true;
                try { direct.Fill(d);proxy.Fill(p); }
                finally {links.Updating=false;}
            };
            void Pin(string file)
            {
                bool shared=links.Map.Remove(file);
                if(related!=null)
                {
                    if(!shared)related.Lines=Lines(related).Where(x=>!SplitPair(x).Contains(file,cmp)).ToArray();
                }
                else {list.Independent.Add(file);list.Pins.Add(file);}
                list.Fill(list.Values.Append(file));
            }
            list.PinRoute=Pin;
            list.AppendRoutes=paths=>{
                foreach(var path in paths)
                {
                    if(other.Values.Contains(path,cmp))continue;
                    if(links.Map.ContainsKey(path)){Pin(path);continue;}
                    if(list.Values.Contains(path,cmp))continue;
                    if(related!=null){Pin(path);continue;}
                    list.Fill(list.Values.Append(path));
                }

            };
            var menu=new ContextMenuStrip();
            list.ContextMenuStrip=menu;
            list.Disposed+=(_,_)=>menu.Dispose();
            menu.Opening+=(_,e)=>{
                while(menu.Items.Count>0)menu.Items[0].Dispose();
                if(list.FocusedItem is not {} item){e.Cancel=true;return;}
                var parent=item.Tag is RouteView.AutoRow row?row.Value:item.Name;
                if(list.Dependencies?.Invoke(parent) is {} details)
                    menu.Items.Add("Показать зависимости",null,(_,_)=>list.ShowDependencies(parent,details));
                if(item.Tag is RouteView.AutoRow auto)
                {
                    menu.Items.Add("Закрепить вручную",null,(_,_)=>{list.RemoveAutomatic(auto);Pin(auto.Value);});
                    menu.Items.Add("Перенести и закрепить вручную",null,(_,_)=>{list.RemoveAutomatic(auto);other.PinRoute!(auto.Value);});
                    return;
                }
                var name=item.Name;
                if(links.Map.ContainsKey(name) || item.Tag!=null || related==null && list.Parents.ContainsKey(name))
                    menu.Items.Add("Сделать самостоятельным",null,(_,_)=>Pin(name));
                if(related!=null)
                    foreach(var pair in Lines(related).Select(SplitPair).Where(x=>x.Length==2 && x.Contains(name,cmp)))
                    {
                        var file=pair.FirstOrDefault(x=>!cmp.Equals(name,x));
                        if(file==null || direct.Values.Contains(file,cmp) || proxy.Values.Contains(file,cmp))continue;
                        menu.Items.Add("Сделать самостоятельным · "+file,null,(_,_)=>Pin(file));
                    }
                e.Cancel=menu.Items.Count==0;
            };
        }
    }
}
