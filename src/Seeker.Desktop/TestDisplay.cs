using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private readonly Dictionary<string,ProbeStep> runningSteps = new();

    private static string[] TestCells(LatencySample? latency,ServerMeasurement? m,ProbeStep step)
    {
        static string Value(double? value,bool failed) => value is double n && double.IsFinite(n)
            ? n.ToString("0") : failed ? "?" : "—";
        static string Flag(bool? value,string? issue) => value is bool yes ? yes ? "Да" : "Нет" : issue==null ? "—" : "?";
        var ping=latency?.MedianMs ?? (m is { LatencyAvailable:true } ? m.LatencyMs : (double?)null);
        bool failed=m?.SpeedIssue!=null;
        string down=step==ProbeStep.Download ? "…" : Value(m?.DownloadMbps,failed);
        string up=step==ProbeStep.Upload ? "…" : Value(m?.UploadMbps,failed && m?.DownloadMbps!=null);
        return [
            step==ProbeStep.Ping ? "…" : Value(ping,latency!=null),
            down=="—" && up=="—" ? "—" : $"{down}/{up}",
            step==ProbeStep.Ip ? "…" : Flag(m is { IpStabilityAvailable:true } ? m.IpStability==1 : null,m?.IpIssue),
            step==ProbeStep.Udp ? "…" : Flag(m?.UdpReachable,m?.UdpIssue)
        ];
    }

    private static string TestHint(LatencySample? latency,ServerMeasurement? m,ProbeStep step)
    {
        var lines=new List<string>();
        if(step!=ProbeStep.None) lines.Add("Идёт проверка — "+(step switch {
            ProbeStep.Ping=>"пинг",ProbeStep.Ip=>"стабильность IP",ProbeStep.Udp=>"UDP",
            ProbeStep.Download=>"загрузка",_=>"отдача" }));
        if(latency is {MedianMs:null} && step!=ProbeStep.Ping)
            lines.Add("Пинг — нет надёжного HTTPS-ответа");
        if(m?.IpIssue!=null) lines.Add("IP — "+m.IpIssue);
        if(m?.UdpIssue!=null) lines.Add("UDP — "+m.UdpIssue);
        if(m?.SpeedIssue!=null) lines.Add("Скорость — "+m.SpeedIssue);
        if(m is {DownloadMbps:not null,UploadMbps:null,SpeedIssue:null,RejectionReason:not null} && step==ProbeStep.None)
            lines.Add("Отдача пропущена после отбраковки");
        lines.Add("— не проверялось, … проверяется, ? нет достоверного результата");
        return "\n"+string.Join("\n",lines);
    }

    private void EndSteps()
    {
        foreach(var (id,step) in runningSteps)
        {
            if(!liveMeasurements.TryGetValue(id,out var m))continue;
            liveMeasurements[id]=m with {
                Running=ProbeStep.None, LiveSpeed=null,
                DownloadMbps=step==ProbeStep.Download ? null : m.DownloadMbps,
                UploadMbps=step==ProbeStep.Upload ? null : m.UploadMbps
            };
        }
        runningSteps.Clear();
        if(displayedDirectBaseline is { Running:not ProbeStep.None }) ShowBaseline(null);
    }
}
