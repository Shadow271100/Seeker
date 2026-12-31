namespace Seeker.Desktop;

using Seeker.Core;
using System.Text.Json;

internal sealed partial class MainForm
{
    // Display only. Never feed an old measurement back into normal AUTO selection.
    private sealed record LastTest(DateTimeOffset When,double? Ping,double? Down,double? Up,
        string[] Details,double? Score);
    private Dictionary<string,LastTest> history=new();
    private string? historyScope;

    private void LoadHistory(string scope)
    {
        if(preview || scope.Length==0 || historyScope==scope)return;
        if(historyScope!=null)ClearTestResults();
        historyScope=scope;
        history.Clear();
        if(scope.Length>0)
        {
            try
            {
                history=JsonSerializer.Deserialize<Dictionary<string,LastTest>>(
                    ReadPreference("LastTest-"+scope)??"{}")??new();
            }
            catch(JsonException){}
        }
        Render();
    }

    private void SaveHistory(ScanReport report,DateTimeOffset when,IReadOnlyDictionary<string,double> scores)
    {
        if(preview || historyScope is not {Length:>0} || historyScope!=ConnectionOptimizer.Network)return;
        foreach(var m in report.Measurements)
        {
            var ping=report.Latencies.GetValueOrDefault(m.ServerId);
            history[m.ServerId]=new(when,ping?.MedianMs,m.DownloadMbps,m.UploadMbps,
                TestCells(ping,m,ProbeStep.None),scores.TryGetValue(m.ServerId,out var n)?n:null);
        }
        WritePreference("LastTest-"+historyScope,JsonSerializer.Serialize(history));
    }

    private void ShowHistory(ServerRow row)
    {
        if(history.GetValueOrDefault(row.Id) is not {Details.Length:4} h)return;
        row.Ping=h.Ping;
        row.Download=h.Down;
        row.Upload=h.Up;
        row.Details=h.Details;
        row.ToolTipText=$"Последний тест {h.When.LocalDateTime:g}"+(h.Score is double score?$" · {score:0.#} баллов":"")+
            "\nДля актуальной оценки запустите Test.";
    }
}
