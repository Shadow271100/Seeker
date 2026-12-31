using System.Text.Json;

namespace Seeker.Core;

public sealed class DeepRejections
{
    public static readonly DeepRejections Shared=new();
    public Func<string,string?>? Load;
    public Action<string,string>? Save;
    public record Sample(DateTimeOffset At,bool Bad);
    public sealed class History
    {
        public List<Sample> Samples {get;set;}=[];
        public int Level {get;set;}
        public DateTimeOffset Until {get;set;}
    }
    private record Rule(string Name,int Bad,int Count,int Hours,int SpanMinutes,int[] Delays);
    private static readonly Rule[] Rules=[
        new("Нет ответа",5,5,12,120,[6,12,24,48]),
        new("Пинг выше 200 мс",7,8,24,210,[6,12,24,48]),
        new("Низкая загрузка",8,10,24,240,[12,24,48,72]),
        new("Низкая отдача",10,12,24,360,[12,24,48,72])];
    private readonly object gate=new();
    private readonly Dictionary<string,Dictionary<string,History[]>> networks=new();
    private Dictionary<string,History[]> Data(string network)
    {
        if(networks.TryGetValue(network,out var data))return data;
        try {
            if(Load?.Invoke(network) is {} json)
                data=JsonSerializer.Deserialize<Dictionary<string,History[]>>(json);
        } catch(JsonException) { }
        return networks[network]=data??new();
    }
    public void Flush(string network)
    {
        lock(gate) if(network.Length>0)Save?.Invoke(network,JsonSerializer.Serialize(Data(network)));
    }
    public void Reset(string network,string id,bool qualityOnly=false)
    {
        lock(gate)
        {
            var data=Data(network);
            if(!data.TryGetValue(id,out var h))return;
            if(qualityOnly)for(int i=1;i<h.Length;i++)h[i]=new();
            else data.Remove(id);
            Flush(network);
        }
    }
    public record Status(string Reason,DateTimeOffset Until);
    public Status? Get(string network,string id,int priority,DateTimeOffset now)
    {
        lock(gate)
        {
            if(network.Length==0 || !Data(network).TryGetValue(id,out var h))return null;
            var reasons=new List<string>();
            var until=now;
            for(int i=0;i<(priority>=ServerPriority.QualityExemption?1:Rules.Length);i++)
            {
                if(h[i].Until<=now)continue;
                if(h[i].Until>until)until=h[i].Until;
                reasons.Add($"{Rules[i].Name} ({h[i].Samples.Count(x=>x.Bad)} из {h[i].Samples.Count}) до {h[i].Until.LocalDateTime:dd.MM HH:mm}");
            }
            return reasons.Count==0?null:new(string.Join(Environment.NewLine,reasons),until);
        }
    }
    public static bool Allowed(string network,string id,int priority) =>
        Shared.Get(network,id,priority,DateTimeOffset.UtcNow)==null;

    public void Observe(string network,string id,int priority,DateTimeOffset now,LatencySample? ping,
        ServerMeasurement? speed,DirectNetworkBaseline? direct,bool networkOk)
    {
        if(network.Length==0)return;
        lock(gate)
        {
            var data=Data(network);
            if(!data.TryGetValue(id,out var h))
                data[id]=h=Rules.Select(_=>new History()).ToArray();
            void Count(int i,bool bad)
            {
                var state=h[i];
                var rule=Rules[i];
                if(state.Level>0)
                {
                    if(!bad){ h[i]=new();return; }
                    if(state.Until>now)return;
                }
                else
                {
                    var list=state.Samples;
                    list.RemoveAll(x=>now-x.At>TimeSpan.FromHours(rule.Hours));
                    double spacing=Math.Max(30,Math.Ceiling((double)rule.SpanMinutes/(rule.Count-1)));
                    if(list.Count>0 && now-list[^1].At<TimeSpan.FromMinutes(spacing))
                    {
                        if(!bad)list[^1]=list[^1] with {Bad=false};
                        return;
                    }
                    list.Add(new(now,bad));
                    if(list.Count>rule.Count)list.RemoveAt(0);
                    if(!bad || list.Count<rule.Count || list.Count(x=>x.Bad)<rule.Bad ||
                        now-list[0].At<TimeSpan.FromMinutes(rule.SpanMinutes))return;
                }
                state.Level=Math.Min(state.Level+1,rule.Delays.Length);
                state.Until=now.AddHours(rule.Delays[state.Level-1]);
            }
            if(ping is {Attempts:>0})
            {
                if(ping.Successes>0 || ping.RawReplies>0)Count(0,false);
                else if(networkOk)Count(0,true);
            }
            if(priority>=ServerPriority.QualityExemption)return;
            if(ping is {Reliable:true,Successes:>0,MedianMs:>=0 and <double.PositiveInfinity})
                Count(1,ping.MedianMs>200);
            if(speed is not {SpeedMeasured:true} || direct==null)return;
            if(speed.DownloadMbps is >=0 and <double.PositiveInfinity && direct.DownloadMbps is >0 and <double.PositiveInfinity)
                Count(2,speed.DownloadMbps<direct.DownloadMbps*ProfileQuality.MinimumDownloadRatio);
            if(speed.UploadMbps is >=0 and <double.PositiveInfinity && direct.UploadMbps is >0 and <double.PositiveInfinity)
                Count(3,speed.UploadMbps<direct.UploadMbps*ProfileQuality.MinimumUploadRatio);
        }
    }
}
