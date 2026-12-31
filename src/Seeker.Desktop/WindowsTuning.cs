using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;
using Seeker.Core;

namespace Seeker.Desktop;

internal record TrialInfo(string Key,bool Restart,string Original,string Candidate);
internal sealed class WindowsTuning
{
    internal const string LockName = @"Global\Seeker.WindowsTuning";
    private const string Journal = @"SOFTWARE\Seeker\TemporaryOptions";
    private record Snapshot(Guid Adapter,SettingTrial[] Active);
    private readonly SettingLease lease;
    private readonly Guid id;
    private SettingTrial[]? choices;

    internal WindowsTuning(Guid adapter)
    {
        id=adapter;
        lease=new(key=>Run("read",key),(key,value)=>Run("apply",key,value),active=>{
            using var hive=Registry.LocalMachine.CreateSubKey(Journal);
            if (active.Count==0) hive.DeleteValue("Pending",false);
            else hive.SetValue("Pending",JsonSerializer.Serialize(new Snapshot(id,active.ToArray())));
            hive.Flush();
        });
    }

    private string Run(string action,string key="",string value="")
    {
        string system=Environment.SystemDirectory;
        string folder=Path.Combine(system,@"WindowsPowerShell\v1.0");
        var psi=new ProcessStartInfo(Path.Combine(folder,"powershell.exe")){
            WorkingDirectory=system,UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardOutput=true,RedirectStandardError=true
        };
        using var resource=typeof(WindowsTuning).Assembly.GetManifestResourceStream("Seeker.WindowsTuning")!;
        using var reader=new StreamReader(resource);
        foreach (var arg in new[]{"-NoProfile","-NonInteractive","-Command",reader.ReadToEnd()}) psi.ArgumentList.Add(arg);
        psi.Environment["PSModulePath"]=Path.Combine(folder,"Modules");
        psi.Environment["SEEKER_ACTION"]=action;
        psi.Environment["SEEKER_NIC"]=id.ToString("B");
        psi.Environment["SEEKER_OPTION"]=key;
        psi.Environment["SEEKER_VALUE"]=value;
        using var process=Process.Start(psi) ?? throw new IOException();
        var output=process.StandardOutput.ReadToEndAsync();
        var errors=process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(75000)) { process.Kill(true); process.WaitForExit(); throw new IOException("Timeout"); }
        errors.GetAwaiter().GetResult();
        var result=output.GetAwaiter().GetResult().Trim();
        if (process.ExitCode!=0 || action!="apply" && result.Length==0) throw new IOException("Windows: "+key);
        return result;
    }

    internal void VerifyReadOnly()
    {
        var info=JsonSerializer.Deserialize<TrialInfo[]>(Command("list"))!;
        if (choices==null || info.Length!=choices.Length || info.Select(o=>o.Key).Distinct().Count()!=info.Length)
            throw new IOException("Invalid capability list");
        foreach (var trial in choices)
            if (Run("read",trial.Key)!=trial.Original) throw new IOException("Readback failed: "+trial.Key);
    }

    internal string Command(string request)
    {
        if (request=="profile")
        {
            choices=JsonSerializer.Deserialize<SettingTrial[]>(Run("profile"))??[];
            return JsonSerializer.Serialize(choices.Select(t=>new TrialInfo(t.Key,t.Restart,t.Original,t.Candidate)));
        }
        if (request=="list")
        {
            try { choices??=JsonSerializer.Deserialize<SettingTrial[]>(Run("list"))??[]; }
            catch(Exception e) when (e is IOException or JsonException or System.ComponentModel.Win32Exception)
            { choices=[]; }
            return JsonSerializer.Serialize(choices.Select(t=>new TrialInfo(t.Key,t.Restart,t.Original,t.Candidate)));
        }
        if (choices==null || request.Split(':') is not [var op,var field] ||
            !int.TryParse(field,out int i) || (uint)i>=choices.Length) throw new IOException();
        var trial=choices[i];
        if (op=="off") { lease.Undo(trial.Key); return "ok"; }
        if (op!="on") throw new IOException();
        return lease.Apply(trial) ? "ok" : "skip";
    }

    internal void Commit()=>lease.Commit();
    internal void Finish()=>lease.Rollback();
    internal static string? Pending()
    {
        using var hive=Registry.LocalMachine.OpenSubKey(Journal);
        return hive?.GetValue("Pending") as string;
    }

    internal static void Restore()
    {
        if (!SystemTunSession.IsAdministrator()) throw new UnauthorizedAccessException();
        if (Pending() is {} json)
        {
            var snapshot=JsonSerializer.Deserialize<Snapshot>(json) ?? throw new IOException();
            new WindowsTuning(snapshot.Adapter).lease.Recover(snapshot.Active.Select(t=>t.Key=="Family" && !t.Original.Contains('/')
                ? t with { Original=t.Original+"/4",Candidate=t.Candidate+"/4" } : t));
        }
    }

    internal static void CheckRecovery()
    {
        try
        {
            if (Pending()==null) return;
            if (Mutex.TryOpenExisting(LockName,out var existing)) { existing.Dispose(); return; }
            if (MessageBox.Show("После прерывания оптимизации остались настройки Windows. Восстановить их сейчас? Адаптер может перезапуститься.",
                    "Seeker",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes) return;
            using var helper=MtuSession.Elevate("--restore-options");
            helper.WaitForExit();
            if (Pending()!=null) throw new IOException();
        }
        catch { MessageBox.Show("Не удалось подтвердить восстановление параметров Windows. Журнал сохранён.","Seeker"); }
    }
}