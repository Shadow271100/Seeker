using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Registry = Seeker.Core.PortableRegistry;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed record DesktopRoutingSettings(string Json, bool ObserveDns, string[] Processes, string[]? ProbeHosts = null, bool? Split = null, TrafficPolicy? Policy = null, Dictionary<string,string[]>? SharedSites = null)
{
    internal static DesktopRoutingSettings Empty => new("""{"proxyHosts":[]}""", false, []);
    private const string Key = @"Software\Seeker\Desktop";
    internal static DesktopRoutingSettings Load()
    {
        using var key = Registry.CurrentUser.OpenSubKey(Key);
        if (key?.GetValue("RoutingRules") is not byte[] data) return Empty;
        var plain = new WindowsUserProtector().Unprotect(data);
        try
        {
            var value = JsonSerializer.Deserialize<DesktopRoutingSettings>(plain) ?? throw new FormatException();
            if (value.Json is null || value.Processes is null) throw new FormatException("Invalid routing settings.");
            _ = RoutingRuleEditor.Parse(value.Json);
            value.Policy?.Checked();
            ValidateProcesses(value.Processes);
            ValidateProbeHosts(value.ProbeHosts ?? []);
            return value;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    internal static string[] ValidateProcesses(IEnumerable<string> names)
    {
        var result = names.Select(n => n.Trim()).Where(n => n.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (result.Length > 32 || result.Any(n => n.Length > 128 || n.Any(c => !char.IsLetterOrDigit(c) && c is not '.' and not '-' and not '_')))
            throw new FormatException("Некорректное имя процесса.");
        return result;
    }

    internal static string[] ValidateProbeHosts(IEnumerable<string> names)
    {
        var result = names.Where(n => !string.IsNullOrWhiteSpace(n)).Select(RoutingHost.Normalize)
            .Distinct(StringComparer.Ordinal).ToArray();
        if (result.Length > 16 || result.Any(n => Uri.CheckHostName(n) != UriHostNameType.Dns))
            throw new FormatException("Некорректный домен проверки.");
        return result;
    }

    internal void Save()
    {
        _ = RoutingRuleEditor.Parse(Json);
        ValidateProcesses(Processes);
        ValidateProbeHosts(ProbeHosts ?? []);
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(this);
        try
        {
            byte[] encrypted = new WindowsUserProtector().Protect(plain);
            using var key = Registry.CurrentUser.CreateSubKey(Key);
            key.SetValue("RoutingRules", encrypted, RegistryValueKind.Binary);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    internal bool UsesRules => Split ?? (Json != Empty.Json || ObserveDns || Processes.Length > 0 || (ProbeHosts?.Length ?? 0) > 0);
    internal DesktopConnection CreateConnection(string? forcedProxyHost = null, bool allowProxyFallback = false)
    {
        // No rules configured means the ordinary full proxy remains in use.
        bool enabled = forcedProxyHost != null && UsesRules;
        var rules = enabled ? RoutingRuleEditor.Parse(Json).CreateRules() : null;
        if (forcedProxyHost == null && Policy?.Active == true)
        {
            rules ??= new RoutingRules { FullProxy = true };
            rules.Policy = Policy.Checked();
        }
        if (rules is not null && forcedProxyHost is not null) rules.SetOverride(forcedProxyHost, true);
        SocksFailureRouter? failure = forcedProxyHost is null || !allowProxyFallback ? null : new(
            new(SocksFailureMode.Direct, allowProxyFallback ? SocksFailureMode.Direct : SocksFailureMode.Reject),
            host => rules?.ClassifyFailureRoute(host, DateTimeOffset.UtcNow) ?? TrafficRouteClass.Proxy);
        return new(rules, enabled && ObserveDns, enabled ? Processes : [], failure, enabled ? ProbeHosts : null);
    }
}

internal sealed class RoutingDialog : Form
{
    private readonly TextBox json = new() { Multiline = true, ScrollBars = ScrollBars.Both, Dock = DockStyle.Fill,
        Font = new Font("Consolas", 10), WordWrap = false };
    private readonly TextBox first = new() { Width = 170 }, second = new() { Width = 170 };
    private readonly TextBox processes = new() { Width = 300 };
    private readonly TextBox probeHosts = new() { Width = 350 };
    private readonly CheckBox dns = new() { Text = "Учитывать CNAME каждые 2 минуты", AutoSize = true };
    private readonly Label message = new() { AutoSize = true, MaximumSize = new(680, 0) };
    public DesktopRoutingSettings? Result { get; private set; }

    internal RoutingDialog(DesktopRoutingSettings settings)
    {
        Text = "Правила доменов";
        Size = new(760, 580);
        StartPosition = FormStartPosition.CenterParent;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6, Padding = new(12) };
        layout.RowStyles.Add(new(SizeType.AutoSize));
        layout.RowStyles.Add(new(SizeType.Percent, 100));
        for (int i = 0; i < 4; i++) layout.RowStyles.Add(new(SizeType.AutoSize));
        Controls.Add(layout);
        layout.Controls.Add(new Label { AutoSize = true, MaximumSize = new(680, 0),
            Text = "В режиме правил через VPN идут только proxyHosts и связанные с ними домены. Остальные идут напрямую. Общий IP сам по себе не подтверждает связь." });
        json.Text = settings.Json;
        layout.Controls.Add(json);
        var edit = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        edit.Controls.Add(first); edit.Controls.Add(second);
        void Change(Action<RoutingRuleEditor> action)
        {
            try { var editor = RoutingRuleEditor.Parse(json.Text); action(editor); json.Text = editor.ToJson(); message.Text = "Правила изменены."; }
            catch (Exception ex) when (ex is ArgumentException or FormatException or System.Text.Json.JsonException)
            { message.Text = "Проверьте домены и JSON."; }
        }
        void Add(string name, Action action)
        {
            var button = new Button { Text = name, AutoSize = true };
            button.Click += (_, _) => action(); edit.Controls.Add(button);
        }
        Add("VPN", () => Change(e => e.SetOverride(first.Text, true)));
        Add("Прямое", () => Change(e => e.SetOverride(first.Text, false)));
        Add("Сброс", () => Change(e => e.SetOverride(first.Text, null)));
        Add("Объединить", () => Change(e => e.SetRelation(first.Text, second.Text, true)));
        Add("Разделить", () => Change(e => e.SetRelation(first.Text, second.Text, false)));
        Add("Сброс связи", () => Change(e => e.SetRelation(first.Text, second.Text, null)));
        layout.Controls.Add(edit);
        var options = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        dns.Checked = settings.ObserveDns; processes.Text = string.Join(", ", settings.Processes);
        options.Controls.Add(dns);
        options.Controls.Add(new Label { Text = "Процессы для временных групп", AutoSize = true });
        options.Controls.Add(processes);
        options.Controls.Add(new Label { Text = "Домены для проверки каждые 2 минуты через прямое и VPN", AutoSize = true });
        probeHosts.Text = string.Join(", ", settings.ProbeHosts ?? []);
        options.Controls.Add(probeHosts);
        layout.Controls.Add(options);
        layout.Controls.Add(message);
        var actions = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        var evidence = new Button { Text = "Проверить связь", AutoSize = true };
        evidence.Click += async (_, _) =>
        {
            evidence.Enabled = false;
            try
            {
                var snapshot = await new WindowsNetworkObserver().CaptureAsync(includeProcesses: true);
                var result = DomainEvidence.Evaluate(snapshot, first.Text, second.Text);
                static string Show(bool? v) => v is null ? "нет данных" : v.Value ? "да" : "нет";
                message.Text = $"CNAME {Show(result.CnameLinked)}, общий IP {Show(result.SharedAddress)}, процесс {Show(result.SameProcess)}. Связь сохраняется вручную.";
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or InvalidOperationException or
                OperationCanceledException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
            { if (!IsDisposed) message.Text = "Не удалось проверить связь."; }
            finally { evidence.Enabled = true; }
        };
        actions.Controls.Add(evidence);
        var save = new Button { Text = "Сохранить", AutoSize = true };
        save.Click += (_, _) =>
        {
            try
            {
                _ = RoutingRuleEditor.Parse(json.Text);
                Result = new(json.Text.Trim(), dns.Checked, DesktopRoutingSettings.ValidateProcesses(processes.Text.Split(',')),
                    DesktopRoutingSettings.ValidateProbeHosts(probeHosts.Text.Split(',').Select(s => s.Trim())));
                DialogResult = DialogResult.OK;
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or System.Text.Json.JsonException)
            { message.Text = "Проверьте JSON и имена процессов."; }
        };
        actions.Controls.Add(save);
        var cancel = new Button { Text = "Отмена", DialogResult = DialogResult.Cancel, AutoSize = true };
        actions.Controls.Add(cancel); CancelButton = cancel;
        layout.Controls.Add(actions);
    }
}
