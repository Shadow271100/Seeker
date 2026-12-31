using Microsoft.Win32;
using Registry = Seeker.Core.PortableRegistry;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed record EngineSettings(EngineKind Manual, EngineKind[] Automatic)
{
    private const string Key = @"Software\Seeker";
    public static EngineSettings Load()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(Key);
            var manual = Enum.TryParse<EngineKind>(k?.GetValue("ManualEngine") as string, out var m) && Enum.IsDefined(m) ? m : EngineKind.Xray;
            var auto = (k?.GetValue("AutomaticEngines") as string ?? "Xray,SingBox,Mihomo")
                .Split(',').Select(s => Enum.TryParse<EngineKind>(s, out var e) && Enum.IsDefined(e) ? (EngineKind?)e : null)
                .Where(e => e.HasValue).Select(e => e!.Value).Distinct().Order().ToArray();
            return new(manual, auto.Length == 0 ? [EngineKind.Xray] : auto);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { return new(EngineKind.Xray, [EngineKind.Xray, EngineKind.SingBox, EngineKind.Mihomo]); }
    }
    public void Save()
    {
        using var k = Registry.CurrentUser.CreateSubKey(Key);
        k.SetValue("ManualEngine", Manual.ToString());
        k.SetValue("AutomaticEngines", string.Join(",", Automatic));
    }
    public static IReadOnlyDictionary<EngineKind, EngineDefinition> Definitions(string? xray, string? hash)
    {
        var result = new Dictionary<EngineKind, EngineDefinition>();
        if (xray != null && hash != null) result[EngineKind.Xray] = new(EngineKind.Xray, xray, hash);
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "vendor", "engines.lock.json"))) root = root.Parent;
        if (root is null) return result;
        void Add(EngineKind kind, string folder, string sha)
        {
            string path = Path.Combine(root.FullName, "vendor", folder, folder + ".exe");
            if (File.Exists(path)) result[kind] = new(kind, path, sha);
        }
        Add(EngineKind.SingBox, "sing-box", "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6");
        Add(EngineKind.Mihomo, "mihomo", "2f36ba5c4168001334f949a3017a6baed7a31dafe106a0d5ac3f492eb1cebcad");
        return result;
    }
    public static string Name(EngineKind kind) => kind switch { EngineKind.Xray => "Xray", EngineKind.SingBox => "sing-box", _ => "Mihomo" };
}

internal sealed class EngineDialog : Form
{
    private readonly ComboBox manual = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly CheckedListBox auto = new() { Dock = DockStyle.Fill, CheckOnClick = true };
    private readonly EngineKind[] kinds;
    public EngineSettings Result { get; private set; }
    public EngineDialog(EngineSettings settings, IEnumerable<EngineKind> available, bool tun)
    {
        Result = settings;
        kinds = available.Order().ToArray();
        Text = "Выбор движков"; StartPosition = FormStartPosition.CenterParent;
        ClientSize = new(390, 285); FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new(12), ColumnCount = 1, RowCount = 5 };
        layout.RowStyles.Add(new(SizeType.AutoSize)); layout.RowStyles.Add(new(SizeType.AutoSize));
        layout.RowStyles.Add(new(SizeType.AutoSize)); layout.RowStyles.Add(new(SizeType.Percent, 100)); layout.RowStyles.Add(new(SizeType.AutoSize));
        layout.Controls.Add(new Label { Text = "Движок для ручного подключения и Test", AutoSize = true });
        foreach (var k in kinds) manual.Items.Add(EngineSettings.Name(k));
        manual.SelectedIndex = Math.Max(0, Array.IndexOf(kinds, settings.Manual));
        layout.Controls.Add(manual);
        layout.Controls.Add(new Label { Text = "Автовыбор по порядку приоритета", AutoSize = true });
        foreach (var k in kinds)
        {
            int i = auto.Items.Add(EngineSettings.Name(k));
            auto.SetItemChecked(i, settings.Automatic.Contains(k));
        }
        layout.Controls.Add(auto);
        var ok = new Button { Text = "Сохранить", DialogResult = DialogResult.None, Dock = DockStyle.Fill };
        ok.Click += (_, _) =>
        {
            var selected = kinds.Where((k, i) => auto.GetItemChecked(i)).ToArray();
            if (selected.Length == 0 || manual.SelectedIndex < 0) return;
            Result = new(kinds[manual.SelectedIndex], selected);
            DialogResult = DialogResult.OK;
        };
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, FlowDirection = FlowDirection.RightToLeft };
        var cancel = new Button { Text = "Отмена", DialogResult = DialogResult.Cancel, AutoSize = true };
        ok.Dock = DockStyle.None;
        ok.AutoSize = true;
        actions.Controls.Add(ok);
        actions.Controls.Add(cancel);
        layout.Controls.Add(actions); Controls.Add(layout); AcceptButton = ok; CancelButton = cancel;
    }
}
