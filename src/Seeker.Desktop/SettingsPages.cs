using Microsoft.Win32;
using Registry = Seeker.Core.PortableRegistry;
using Seeker.Core;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Nodes;
using static Seeker.Desktop.DashboardTheme;

namespace Seeker.Desktop;

internal sealed record ProbePreferences(string Target = NetworkMeasurements.DefaultPingUrl,
    string IpOne = "https://api.ipify.org/",
    string Resolver = "1.1.1.1", int Parallel = 8, int AutoMinutes = 10, int Seconds = 5, int Streams = 4, int DownloadTariff = 0, int UploadTariff = 0)
{
    internal void Validate()
    {
        foreach (var address in new[] { Target, IpOne })
            if (!Uri.TryCreate(address, UriKind.Absolute, out var u) || u.Scheme != "https" ||
                u.UserInfo.Length != 0 || u.Fragment.Length != 0)
                throw new FormatException("Для проверки нужен полный адрес https:// без логина и пароля.");
        if (!IPAddress.TryParse(Resolver, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            throw new FormatException("Для проверки UDP нужен IPv4-адрес DNS-сервера.");
        if (DownloadTariff is < 0 or > 100000 || UploadTariff is < 0 or > 100000 || Seconds is < 1 or > 10 || Streams is < 1 or > 4 || Parallel is < 1 or > 8 || AutoMinutes is < 1 or > 1440)
            throw new FormatException("Проверьте интервалы и число проверок.");
    }
}

internal sealed record UserOptions(bool Tray, int Refresh, ProbePreferences Tests, int ProbeVersion = 0, bool StartMinimized = false,
    bool ConnectLast = true, bool Restore = true, bool AlwaysConnect = false, bool StartupFallback = true,
    int RecoveryMinutes = 2, int RecoveryDelta = 100, bool RecoveryFallback = true, bool FastAutoRecovery = true,
    int StartupPolicyVersion = 0, bool DetectLatencyIncrease = true)
{
    internal const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    internal static UserOptions Defaults => new(false, 60, new());
    internal static UserOptions Load()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Seeker");
            if (k?.GetValue("Options") is not byte[] data) return Defaults;
            var options = JsonSerializer.Deserialize<UserOptions>(new WindowsUserProtector().Unprotect(data));
            if (options?.Tests == null || options.Refresh is < 1 or > 10080) return Defaults;
            options=options with { Tests=options.Tests with { Streams=4, Parallel=Math.Clamp(options.Tests.Parallel,1,8) } };
            options.Tests.Validate();
            if(options.StartupPolicyVersion==0)
                options=options with {StartupPolicyVersion=1,
                    ConnectLast=options.ConnectLast || (Registry.GetValue(@"HKEY_CURRENT_USER\Software\Seeker","ConnectionIntent",null) as string)=="1"};
            if(options.RecoveryMinutes is <1 or >1440 || options.RecoveryDelta is <1 or >60000)
                options=options with {RecoveryMinutes=2,RecoveryDelta=100};
            return options.ProbeVersion == 0 && options.Tests.Target == "https://cp.cloudflare.com/"
                ? options with { ProbeVersion = 1, Tests = options.Tests with { Target = NetworkMeasurements.DefaultPingUrl } }
                : options;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or
            FormatException or System.Security.Cryptography.CryptographicException) { return Defaults; }
    }
    internal void Save(bool? startup)
    {
        using var k = Registry.CurrentUser.CreateSubKey(@"Software\Seeker");
        var data = new WindowsUserProtector().Protect(JsonSerializer.SerializeToUtf8Bytes(this));
        if (startup is bool enable)
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            var path = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "Seeker.Desktop.exe");
            if (!File.Exists(path)) path = Path.Combine(AppContext.BaseDirectory, "Seeker.Desktop.exe");
            if (enable && !File.Exists(path)) throw new IOException("Не найден файл запуска Seeker.");
            if (enable) key.SetValue("Seeker", $"\"{path}\"" + (StartMinimized ? " --minimized" : ""));
            else key.DeleteValue("Seeker", false);
        }
        k.SetValue("Options", data);
    }
}

internal sealed partial class MainForm
{
    private UserOptions preferences = UserOptions.Defaults;
    private ProbePreferences? pendingTests;
    private Panel? settingsPage;
    private Action? commitPage;
    private NotifyIcon? trayIcon;
    private bool exitTray;

    internal int RestoreMessage;
    internal void Restore()
    {
        if(closing || IsDisposed)return;
        if (!Visible) Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        if (!preview) { BringToFront(); Activate(); }
    }

    internal void VerifyInstanceRestore(string suffix)
    {
        Show();
        Application.DoEvents();
        if(trayIcon?.Visible!=true)throw new InvalidOperationException("Missing tray icon on startup");
        for (int attempt = 0; attempt < 2; attempt++)
        {
            if (attempt == 0) HideToTray();
            else WindowState = FormWindowState.Minimized;
            var start = new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!)
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true };
            if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                start.ArgumentList.Add(typeof(MainForm).Assembly.Location);
            start.ArgumentList.Add("--ui-instance-child");
            start.ArgumentList.Add(suffix);
            using var child = System.Diagnostics.Process.Start(start)!;
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while ((!child.HasExited || child.ExitCode == 0 && (!Visible || WindowState == FormWindowState.Minimized)) && watch.ElapsedMilliseconds < 12000)
            { Application.DoEvents(); Thread.Sleep(10); }
            if (child.HasExited && child.ExitCode != 0) Console.Error.WriteLine(child.StandardError.ReadToEnd());
            if (!child.HasExited || child.ExitCode != 0 || !Visible || WindowState == FormWindowState.Minimized || trayIcon?.Visible!=true)
                throw new InvalidOperationException($"Restore {attempt} exited={child.HasExited} code={(child.HasExited ? child.ExitCode : -1)} visible={Visible} state={WindowState} tray={trayIcon?.Visible}");
        }
    }

    internal void VerifyHiddenExit()
    {
        if(!preview)throw new InvalidOperationException();
        HideToTray();
        bool flashed=false;
        VisibleChanged+=(_,_)=>flashed|=Visible;
        Run(()=>Task.Delay(300));
        trayIcon!.ContextMenuStrip!.Items[1].PerformClick();
        Restore();
        var watch=System.Diagnostics.Stopwatch.StartNew();
        while(!IsDisposed && watch.ElapsedMilliseconds<4000){Application.DoEvents();Thread.Sleep(10);}
        if(!IsDisposed || flashed)throw new InvalidOperationException("Exit failed or window reappeared");
        Console.WriteLine("Hidden exit OK");
    }

    private void EnsureTrayIcon()
    {
        if (trayIcon == null)
        {
            var menu = new ContextMenuStrip();
            StyleMenu(menu);
            trayIcon = new NotifyIcon { Icon = Icon ?? SystemIcons.Application, Text = "Seeker", ContextMenuStrip = menu };
            trayIcon.DoubleClick += (_, _) => Restore();
            menu.Items.Add("Открыть Seeker", null, (_, _) => Restore());
            menu.Items.Add("Выйти", null, (_, _) => { exitTray = true; Close(); });
            Disposed += (_, _) => { trayIcon.Dispose(); menu.Dispose(); };
        }
        trayIcon.Visible = true;
    }

    private void HideToTray()
    {
        EnsureTrayIcon();
        Hide();
    }

    private string? pageCommand;
    private Button? pageApply, pageCancel;
    private bool importing, importPage;
    private void RefreshPageActions()
    {
        if (pageApply == null) return;
        pageApply.Enabled = !busy || restoring;
        pageApply.Text = importing ? "Импорт…" : busy && !restoring ? "Занято…" : importPage ? "Добавить" : "Сохранить";
        pageCancel!.Enabled = !importing;
    }
    private string? originalFields;
    private static string Snapshot(Fields f, int limit=int.MaxValue,int start=0) => JsonSerializer.Serialize(f.Controls.Cast<Control>().Where(c=>c.TabIndex>=start && c.TabIndex<limit)
        .OrderBy(c=>c.TabIndex).Select(c=>c switch {
            RouteView routes=>JsonSerializer.Serialize(new{routes.Values,routes.PinnedEndpoints,routes.Removed,Owners=routes.OwnerDraw?null:routes.Links.Map,routes.Pins}),
            DataGridView grid=>JsonSerializer.Serialize(grid.Rows.Cast<DataGridViewRow>().Select(r=>r.Cells.Cast<DataGridViewCell>().Select(cell=>cell.Value))),
            CheckBox box=>box.Checked.ToString(),
            NumericUpDown number=>number.Value.ToString(),
            ComboBox combo when combo.Name!="DirectProfiles"=>combo.SelectedIndex.ToString(),
            TextBox text when !text.ReadOnly=>text.Text,
            ListBox list when list.Name!="AliasPreview"=>JsonSerializer.Serialize(list.Items.Cast<object>().Select(i=>i.ToString())),
            _=>null
        }));
    private bool Unchanged() => !importPage && settingsPage?.Controls.OfType<Fields>().FirstOrDefault() is {} fields
        && originalFields==Snapshot(fields);

    private bool LeavePage()
    {
        if (importing) return false;
        if (importPage || Unchanged()) { CloseSettings(); return true; }
        var choice = MessageBox.Show(this, "Сохранить настройки перед выходом из раздела?", "Seeker",
            MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (choice == DialogResult.Yes) SaveSettings();
        if (choice == DialogResult.No) CloseSettings();
        return settingsPage == null;
    }
    private Action? refreshLearned;
    private void CloseSettings()
    {
        if (importing) return;
        pageCommand = null;
        pageApply = pageCancel = null;
        importPage = false;
        refreshLearned=null;
        var old = settingsPage;
        settingsPage = null;
        commitPage = null;
        old?.Dispose();
        foreach (Control c in dashboardRoot!.Controls)
            if (dashboardRoot.GetRow(c) > 0) c.Visible = true;
        ArrangeDashboard();
        UpdateControls();
    }

    private void SaveSettings()
    {
        if(restoring && busy){afterOperation=()=>{if(settingsPage!=null)SaveSettings();return Task.CompletedTask;};operation?.Cancel();return;}
        if (busy)
        {
            MessageBox.Show(this, "Дождитесь окончания текущей операции.", "Seeker");
            return;
        }
        if(Unchanged()) { CloseSettings(); return; }
        try { commitPage!(); if (!importPage && settingsPage != null) CloseSettings(); }
        catch (Exception e) when (!preview)
        {
            MessageBox.Show(this, e.Message, "Проверьте настройки", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static bool ScrollPage(Control source, ref Message message)
    {
        if (message.Msg != 0x020A) return false;
        for (var parent = source.Parent; parent != null; parent = parent.Parent)
            if (parent is Fields page)
            {
                message.Result = SendMessage(page.Handle, message.Msg, message.WParam, message.LParam);
                return true;
            }
        return false;
    }

    private sealed class PageNumber : NumericUpDown
    {
        protected override void WndProc(ref Message m)
        {
            if (!ScrollPage(this, ref m)) base.WndProc(ref m);
        }
    }

    private sealed class DarkChoice : ComboBox
    {
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x020A && !DroppedDown && ScrollPage(this, ref m)) return;
            base.WndProc(ref m);
        }

        public DarkChoice()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            DropDownStyle = ComboBoxStyle.DropDownList;
            FlatStyle = FlatStyle.Flat;
            BackColor = DashboardTheme.Border;
            ForeColor = DashboardTheme.Text;
            FontChanged += (_, _) => ItemHeight = Font.Height + 7;
        }
        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            var bg = e.State.HasFlag(DrawItemState.Selected) ? ServerSelection : Color.FromArgb(32,40,50);
            using var brush = new SolidBrush(bg);
            e.Graphics.FillRectangle(brush,e.Bounds);
            if (e.Index >= 0 && e.Index < Items.Count)
                TextRenderer.DrawText(e.Graphics, GetItemText(Items[e.Index]), Font, Rectangle.Inflate(e.Bounds,-5,0),
                    Enabled ? DashboardTheme.Text : Muted, TextFormatFlags.NoPrefix | TextFormatFlags.VerticalCenter |
                    TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis);
        }
    }

    private sealed class Fields : Panel
    {
        internal Fields()
        {
            DoubleBuffered = true;
            AutoScroll = true;
            Font = new Font("Segoe UI", 11.5f);
            Dock = DockStyle.Fill;
            BackColor = Background;
            ForeColor = DashboardTheme.Text;
        }
        [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr handle, string theme, string? id);
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            SetWindowTheme(Handle, "DarkMode_Explorer", null);
        }
        private readonly Dictionary<Control, string> sections = new();
        private string section = "", currentSection = "";
        internal void Section(string name)
        {
            section = name;
            if (currentSection.Length == 0) currentSection = name;
        }
        internal ComboBox Choice(string title, string[] items, int selected = 0)
        {
            if (title.Length > 0) LabelLine(title);
            var box = Add(new DarkChoice { AccessibleName = title, DropDownStyle = ComboBoxStyle.DropDownList,
                FlatStyle = FlatStyle.Flat, BackColor = DashboardTheme.Border, ForeColor = DashboardTheme.Text });
            box.Items.AddRange(items);
            box.SelectedIndex = selected;
            return box;
        }
        internal void Navigate(string name)
        {
            if (currentSection == name) return;
            var freeze = Visible && IsHandleCreated;
            if (freeze) SendMessage(Handle, 11, IntPtr.Zero, IntPtr.Zero);
            try
            {
                SuspendLayout();
                try
                {
                    AutoScrollPosition = Point.Empty;
                    foreach (var (c, category) in sections) if (category == currentSection) c.Visible=false;
                    currentSection=name;
                    PositionFields();
                    foreach (var (c, category) in sections) if (category==name && c.Tag is not true) c.Visible=true;
                }
                finally { ResumeLayout(true); }
            }
            finally
            {
                if (freeze) { SendMessage(Handle, 11, (IntPtr)1, IntPtr.Zero); Invalidate(true); }
            }
        }
        internal Control? Navigation(bool tabs=false)
        {
            if (section.Length == 0) return null;
            if(tabs)
            {
                var names=sections.Values.Distinct().Where(n=>n.Length>0).ToArray();
                var bar=new TableLayoutPanel{Dock=DockStyle.Top,Height=48,ColumnCount=names.Length,RowCount=1,Padding=new(4)};
                foreach(var _ in names)bar.ColumnStyles.Add(new(SizeType.Percent,100f/names.Length));
                bar.RowStyles.Add(new(SizeType.Percent,100));
                foreach(var name in names)
                {
                    var tab=PageButton(name,name==currentSection);
                    tab.Font=new Font("Segoe UI",8.5f);
                    tab.Dock=DockStyle.Fill;
                    tab.Click+=(_,_)=>{
                        Navigate(name);
                        foreach(Control c in bar.Controls)c.BackColor=c==tab?ToggleActive:Surface;
                    };
                    bar.Controls.Add(tab);
                }
                return bar;
            }
            var wrapper = new Panel { Dock = DockStyle.Top, Height = 43, Padding = new(20, 3, 20, 4), BackColor = Surface };
            var selector = new DarkChoice { Dock = DockStyle.Fill, Name = "ConnectionNavigation", AccessibleName = "Раздел соединения",
                DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat, BackColor = DashboardTheme.Border,
                ForeColor = DashboardTheme.Text };
            selector.Items.AddRange(sections.Values.Distinct().Where(x => x.Length != 0).ToArray());
            selector.SelectedIndex = 0;
            selector.SelectedIndexChanged += (_, _) => Navigate((string)selector.SelectedItem!);
            wrapper.Controls.Add(selector);
            return wrapper;
        }
        internal void Group(CheckBox check, int from)
        {
            var members = sections.Keys.Skip(from).ToArray();
            void Sync()
            {
                SuspendLayout();
                foreach (var c in members) { c.Tag = !check.Checked; c.Visible = check.Checked && sections[c] == currentSection; }
                ResumeLayout(true);
                PerformLayout();
            }
            check.CheckedChanged += (_, _) => Sync();
            Sync();
        }
        private bool layingOut;
        protected override void OnLayout(LayoutEventArgs e)
        {
            if (layingOut || !IsHandleCreated) { base.OnLayout(e); return; }
            layingOut = true;
            try
            {
                PositionFields();
                base.OnLayout(e);
            }
            finally { layingOut = false; }
        }
        private void PositionFields()
        {
                int width = Math.Min(currentSection=="Маршрутизация"?920:660, Math.Max(150, Width - 44 - SystemInformation.VerticalScrollBarWidth));
                int x = (Width - width - SystemInformation.VerticalScrollBarWidth) / 2;
                int y = 0;
                foreach (Control c in sections.Keys)
                {
                    if (c.Tag is true || sections[c] != currentSection) continue;
                    if(c is TreeView)c.Height=Math.Clamp(ClientSize.Height-8,40,210);
                    if (c is RouteView view) c.Height=Math.Clamp(ClientSize.Height-8,80,view.OwnerDraw?210:155);
                    if (c is CheckBox check)
                        c.Height = Math.Max(30, TextRenderer.MeasureText(check.Text, check.Font, new Size(width - 28, 0),
                            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height + 8);
                    if (c is Label l)
                    {
                        y += l.ForeColor == Teal ? 13 : 4;
                        c.Height = TextRenderer.MeasureText(l.Text, l.Font, new Size(width, 0),
                            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height + 5;
                    }
                    c.SetBounds(x, y + AutoScrollPosition.Y, width, c.Height);
                    y += c.Height + 5;
                }
                AutoScrollMinSize = new(0, y + 15);
        }
        internal T Add<T>(T c) where T : Control
        {
            c.TabIndex = sections.Count;
            sections[c] = section;
            if (section != currentSection) c.Visible = false;
            Controls.Add(c);
            return c;
        }
        internal void LabelLine(string value, bool heading = false) =>
            Add(new Label { Text = value, UseMnemonic = false, ForeColor = heading ? Teal : Muted });
        internal CheckBox Check(string name, bool value) =>
            Add(new CheckBox { Text = name, Checked = value, Height = 30, FlatStyle = FlatStyle.Flat });
        internal TextBox Field(string name, string value, bool multi = false)
        {
            LabelLine(name);
            return Add(new TextBox { AccessibleName = name, Text = value, Multiline = multi, AcceptsReturn = multi,
                ScrollBars = multi ? ScrollBars.Vertical : ScrollBars.None, Height = multi ? 76 : 28,
                BackColor = Color.FromArgb(32, 40, 50), ForeColor = DashboardTheme.Text, BorderStyle = BorderStyle.FixedSingle });
        }
        internal NumericUpDown Number(string name, int value, int max, int min=1)
        {
            LabelLine(name);
            return Add(new PageNumber { AccessibleName = name, Minimum = min, Maximum = max, Value = value,
                BackColor = Color.FromArgb(32, 40, 50), ForeColor = DashboardTheme.Text, BorderStyle = BorderStyle.FixedSingle });
        }
    }

    private static Button PageButton(string label, bool primary = false)
    {
        var button = new Button { Text = label, Size = new(124, 34), FlatStyle = FlatStyle.Flat,
            ForeColor = DashboardTheme.Text, BackColor = primary ? ToggleActive : Surface };
        button.FlatAppearance.BorderColor = primary ? Teal : DashboardTheme.Border;
        return button;
    }

    internal void ShowSettingsPage(bool network=false)
    {
        ShowPage("Настройки",UnifiedSettingsPage,false);
        if(network)settingsPage?.Controls.OfType<Fields>().Single().Navigate("Туннелирование");
    }

    internal void ShowSettingsSection(string section)
    {
        ShowSettingsPage();
        settingsPage?.Controls.OfType<Fields>().Single().Navigate(section);
    }

    private sealed class BufferedSettingsPanel : Panel
    {
        internal BufferedSettingsPanel()
        {
            DoubleBuffered=true;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }
    }

    private void ShowPage(string label, Func<Fields, Action> build, bool add)
    {
        if (settingsPage != null) return;
        var page = new BufferedSettingsPanel { Visible=false, Font = new Font("Segoe UI", 12),
            BackColor = Surface, ForeColor = DashboardTheme.Text };
        var body = new Fields();
        var header = new Label { Visible=label!="Настройки", Text = (add ? "Добавить VPN   /   " : "") + label,
            Dock = DockStyle.Top, Height = 40, Padding = new(18, 0, 0, 0), TextAlign = ContentAlignment.MiddleLeft };
        var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 52, Padding = new(6),
            FlowDirection = FlowDirection.RightToLeft, WrapContents = false };
        var ok = PageButton("Сохранить", true);
        var cancel = PageButton("Отмена");
        ok.Click += (_, _) => SaveSettings();
        cancel.Click += (_, _) => CloseSettings();
        footer.Controls.AddRange([ok, cancel]);
        page.Controls.AddRange([body, header, footer]);
        try { commitPage = build(body); }
        catch { page.Dispose(); throw; }
        if (body.Navigation(label=="Настройки") is { } navigation)
        {
            page.Resize += (_, _) => header.Visible = label!="Настройки" && page.Height >= 320;
            page.Controls.Add(navigation);
            page.Controls.SetChildIndex(navigation, 1);
        }
        pageCommand = label;
        pageApply = ok;
        pageCancel = cancel;
        importPage = add;
        RefreshPageActions();
        settingsPage = page;
        dashboardRoot!.SuspendLayout();
        foreach (Control c in dashboardRoot.Controls)
            if (dashboardRoot.GetRow(c) > 0) c.Visible = false;
        page.Dock = DockStyle.Fill;
        page.Margin = Padding.Empty;
        dashboardRoot.Controls.Add(page, 0, 1);
        dashboardRoot.SetRowSpan(page, 3);
        page.BringToFront();
        dashboardRoot.ResumeLayout(true);
        page.PerformLayout();
        page.Visible=true;
        body.PerformLayout();
        body.SelectNextControl(null, true, true, true, false);
        originalFields=Snapshot(body);
    }

    private Action UnifiedSettingsPage(Fields f)
    {
        f.Section("Клиент");
        bool started=!preview && Registry.GetValue(@"HKEY_CURRENT_USER\"+UserOptions.RunKey,"Seeker",null) is string;
        f.LabelLine("Запуск при входе",true);
        var startup=f.Check("Запускать при входе в Windows",started);
        var minimized=f.Check("Запускать свёрнутым",preferences.StartMinimized);
        minimized.Enabled=startup.Checked;
        startup.CheckedChanged+=(_,_)=>minimized.Enabled=startup.Checked;
        f.LabelLine("Подключение при запуске",true);
        var connect=f.Check("Подключаться к последнему активному серверу",preferences.ConnectLast);
        var always=f.Check("Подключаться, даже если при закрытии не было подключения",preferences.AlwaysConnect);
        var startupFallback=f.Check("Быстро найти замену, если сервер недоступен",preferences.StartupFallback);
        void SyncStartup(){always.Enabled=startupFallback.Enabled=connect.Checked;}
        connect.CheckedChanged+=(_,_)=>SyncStartup();SyncStartup();
        f.LabelLine("Тарифная скорость",true);
        var options=preferences.Tests;
        var down=f.Number("Входящая скорость, Мбит/с",options.DownloadTariff,100000,0);
        var up=f.Number("Исходящая скорость, Мбит/с",options.UploadTariff,100000,0);
        f.LabelLine("0 использует измеренную прямую скорость.");
        var tray=f.Check("Сворачивать при закрытии",preferences.Tray);
        f.LabelLine("Восстановление",true);
        var recoveryMinutes=f.Number("Интервал проверки обрыва, мин",preferences.RecoveryMinutes,1440);
        var detectIncrease=f.Check("Считать рост задержки обрывом",preferences.DetectLatencyIncrease);
        var delta=f.Number("Порог роста задержки, мс",preferences.RecoveryDelta,60000);
        delta.Enabled=detectIncrease.Checked;
        detectIncrease.CheckedChanged+=(_,_)=>delta.Enabled=detectIncrease.Checked;
        var restore=f.Check("Переподключаться к серверу после обрыва",preferences.Restore);
        var recoveryFallback=f.Check("Быстро найти замену при недоступности сервера",preferences.RecoveryFallback);
        restore.CheckedChanged+=(_,_)=>recoveryFallback.Enabled=restore.Checked;
        recoveryFallback.Enabled=restore.Checked;
        f.LabelLine("При AUTO действует поведение из раздела автовыбора.");
        f.LabelLine("Автовыбор",true);
        var engines=pendingEngines??engineSettings;
        var checks=Enum.GetValues<EngineKind>().Select(kind=>(kind,box:f.Check(EngineSettings.Name(kind),engines.Automatic.Contains(kind)))).ToArray();
        var cycle=f.Number("Интервал теста серверов, мин",options.AutoMinutes,1440);
        var behavior=f.Choice("При обрыве в AUTO",["Обычный подбор сервера","Быстрое восстановление, затем обычный подбор"],preferences.FastAutoRecovery?1:0);
        f.LabelLine("Обновление",true);
        var refresh=f.Check("Автоматически обновлять подписки",autoSubscriptions.Checked);
        var interval=f.Number("Интервал обновления, мин",preferences.Refresh,10080);
        interval.Enabled=refresh.Checked;refresh.CheckedChanged+=(_,_)=>interval.Enabled=refresh.Checked;
        f.LabelLine("Тесты",true);
        var parallel=f.Number("Одновременных проверок IP и UDP (1–8)",options.Parallel,8);
        f.LabelLine("Пинг проверяется отдельно, до 10 серверов одновременно. Скорость измеряется по очереди.");
        var seconds=f.Number("Время замера скорости, с (1–10)",options.Seconds,10);
        f.LabelLine("Адреса проверок",true);
        var target=f.Field("Адрес проверки задержки",options.Target);
        var one=f.Field("Проверка внешнего IP",options.IpOne);
        var resolver=f.Field("DNS для проверки UDP",options.Resolver);
        f.LabelLine("Региональные площадки пинга и скорости",true);
        var sites=f.Field("Прямое соединение",string.Join(Environment.NewLine,TestRegions.Direct.Select(s=>TestRegions.Ping(s).ToString())),true);
        sites.ReadOnly=true;sites.Height=92;
        var vpnSites=f.Field("Через VPN",string.Join(Environment.NewLine,TestRegions.Vpn.Select(s=>TestRegions.Ping(s).ToString())),true);
        vpnSites.ReadOnly=true;vpnSites.Height=92;
        var speedSites=f.Field("Адреса загрузки и отдачи",string.Join(Environment.NewLine,TestRegions.Direct.Concat(TestRegions.Vpn)
            .Select(s=>TestRegions.Label(s)+" · "+TestRegions.Endpoint(s,true,0))),true);
        speedSites.ReadOnly=true;speedSites.Height=110;
        f.LabelLine("Оптимизация",true);
        DirectPage(f);
        f.Section("Туннелирование");
        int boundary=f.Controls.Count;
        var saveRoutes=ConnectionPage(f);
        int routeBoundary=f.Controls.Count;
        var original=Snapshot(f,routeBoundary,boundary);
        return ()=>
        {
            var tests=new ProbePreferences(target.Text.Trim(),one.Text.Trim(),resolver.Text.Trim(),(int)parallel.Value,
                (int)cycle.Value,(int)seconds.Value,4,(int)down.Value,(int)up.Value);
            tests.Validate();
            var selected=checks.Where(x=>x.box.Checked).Select(x=>x.kind).ToArray();
            if(selected.Length==0)throw new FormatException("Выберите хотя бы один движок для AUTO.");
            var next=preferences with {Tray=tray.Checked,StartMinimized=minimized.Checked,ConnectLast=connect.Checked,
                AlwaysConnect=always.Checked,StartupFallback=startupFallback.Checked,Restore=restore.Checked,
                RecoveryMinutes=(int)recoveryMinutes.Value,RecoveryDelta=(int)delta.Value,DetectLatencyIncrease=detectIncrease.Checked,RecoveryFallback=recoveryFallback.Checked,
                FastAutoRecovery=behavior.SelectedIndex==1,StartupPolicyVersion=1,Refresh=(int)interval.Value,Tests=tests,ProbeVersion=1};
            if(original!=Snapshot(f,routeBoundary,boundary))saveRoutes();
            if(!selected.SequenceEqual(engines.Automatic))SetEngineSettings(engines with {Automatic=selected});
            if(!preview)next.Save(startup.Checked==started && (!started || minimized.Checked==preferences.StartMinimized)?null:startup.Checked);
            preferences=next;
            autoSubscriptions.Checked=refresh.Checked;
            nextSubscriptionRefresh=DateTimeOffset.UtcNow.AddMinutes(next.Refresh);
            if(connection!=null)pendingTests=tests==DesktopConnection.Tests?null:tests;
            else if(tests!=DesktopConnection.Tests){DesktopConnection.Configure(tests);ClearTestResults();}
        };
    }

    private static string[] Lines(TextBox box) => box.Lines.Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();

    private Action ConnectionPage(Fields f)
    {
        var active = pendingTunChange ? pendingTun : tunSettings;
        var current = active ?? rememberedTun;
        f.LabelLine("Режим подключения", true);
        bool enabled = active != null;
        var before = pendingRouting ?? routingSettings ?? DesktopRoutingSettings.Empty;
        var fallback = f.Choice("Основное подключение", ["Direct", "Proxy"],
            (current?.DefaultDirect ?? (current?.OnlyApps == true || before.UsesRules)) ? 0 : 1);
        f.LabelLine("Для трафика без правил. Direct — напрямую, Proxy — через VPN. Включите TUN в главном окне.");
        var ipv6 = f.Check("Разрешить IPv6 в туннеле", current?.Ipv6 ?? true);
        f.LabelLine("Размер пакета", true);
        var customMtu = f.Check("Задать MTU вручную", current?.Mtu > 0);
        var mtu = f.Number("MTU в байтах (1280–9000)", current?.Mtu > 0 ? current.Mtu : 1500, 9000);
        mtu.Minimum = 1280;
        mtu.Enabled = customMtu.Checked;
        customMtu.CheckedChanged += (_, _) => mtu.Enabled = customMtu.Checked;
        f.LabelLine("DNS через VPN", true);
        f.LabelLine("Запросы на порт 53 идут через VPN даже для исключённых приложений. Укажите адреса IPv4.");
        var dns = f.Field("Основной сервер", current?.DnsAddress ?? "1.1.1.1");
        var backup = f.Field("Дополнительный сервер (необязательно)", current?.BackupDns ?? "");
        var service = f.Choice("Заполнить адреса", ["Свои адреса", "Cloudflare", "Google", "Quad9"]);
        service.SelectedIndexChanged += (_, _) =>
        {
            if (service.SelectedIndex > 0) (dns.Text, backup.Text) = service.SelectedIndex switch
            {
                1 => ("1.1.1.1", "1.0.0.1"), 2 => ("8.8.8.8", "8.8.4.4"), _ => ("9.9.9.9", "149.112.112.112")
            };
        };
        f.LabelLine("При сбое туннеля", true);
        var retry = f.Check("Один раз переподключиться после сбоя", current?.RetryOnce == true);
        f.LabelLine("При остановке TUN Windows восстанавливает обычную сеть. Во время перезапуска возможен прямой трафик.");
        var savedBook=Book(tunSettings?.OutboundAdapterId??routeProfile?.Id??current?.OutboundAdapterId??Guid.Empty);
        f.Section("Маршрутизация");
        int hiddenStart=f.Controls.Count;
        f.LabelLine("Авто — сохранённый маршрут. ПКМ по записи позволяет закрепить её вручную или перенести.");
        if(savedBook.StorageError)f.LabelLine("Не удалось прочитать или сохранить автоматические маршруты.");
        var apps = RouteList(f, "Direct", true, current?.DirectApplications ?? []);
        var includes = RouteList(f, "Proxy", true, current?.VpnApplications ?? []);
        if(current?.ProcessParents is {} saved)
        {
            apps.Parents=new(saved,StringComparer.OrdinalIgnoreCase);
            includes.Parents=new(saved,StringComparer.OrdinalIgnoreCase);
        }
        apps.Independent=includes.Independent=new(current?.IndependentApps??[],StringComparer.OrdinalIgnoreCase);
        ConfigureOwnership(apps,includes,new Ownership(current?.AppOwners));
        WatchDependencies(f,apps,includes);
        var json = JsonNode.Parse(before.Json)!.AsObject();
        string[] Hosts(string key) => (json[key]?.AsArray() ?? []).Select(x => x!.GetValue<string>()).ToArray();
        var direct = RouteList(f, "Direct", false, Hosts("directHosts"));
        var proxy = RouteList(f, "Proxy", false, Hosts("proxyHosts"));
        string Pairs(string key) => string.Join(Environment.NewLine, (json[key]?.AsArray() ?? []).Select(x => string.Join(" ", x!.AsArray().Select(y => y!.GetValue<string>()))));
        var observe = f.Check("Учитывать другие имена сайта (CNAME)", before.ObserveDns);
        var related = f.Field("Направлять вместе", Pairs("relatedHosts"), true);
        var separate = f.Field("Не объединять", Pairs("separateHosts"), true);
        ConfigureOwnership(direct,proxy,new Ownership(before.SharedSites),related);
        var savedLinks=RoutingRuleEditor.Parse(before.Json);
        string? RelatedInfo(string parent,bool app,bool via)
        {
            var names=savedBook.Dependencies(parent).AsEnumerable();
            if(!app)
            {
                names=names.Concat(savedLinks.AutomaticDomains(parent));
                names=names.Concat(savedBook.SitesUsing(parent).Select(site=>"Используется на "+site));
            }
            var info=string.Join("\n",names.Where(x=>x!=parent).Distinct().Order());
            return info.Length==0?null:info;
        }
        RouteView[] lists=[apps,includes,direct,proxy];
        Action? refreshTrees=null;
        var displayed=(savedBook.Revision,savedBook.DependencyVersion);
        refreshLearned=()=>
        {
            var latest=(savedBook.Revision,savedBook.DependencyVersion);
            if(latest==displayed || apps.IsDisposed)return;
            displayed=latest;
            foreach(var list in lists)
            {
                list.BeginUpdate();
                try { list.DrawAutomatic(); }
                finally { list.EndUpdate(); }
            }
            refreshTrees?.Invoke();
        };
        foreach(var list in lists)
        {
            bool isApp=list==apps || list==includes,via=list==includes || list==proxy;
            list.Dependencies=name=>RelatedInfo(name,isApp,via);
            list.Automatic=()=>isApp
                ?savedBook.Programs(via).Except(apps.Values.Concat(includes.Values),StringComparer.OrdinalIgnoreCase)
                    .Select(x=>new RouteView.AutoRow(x,null,RelatedInfo(x,true,via)))
                :savedBook.Snapshot().Where(r=>r.Proxy==via && !direct.Values.Concat(proxy.Values)
                    .Any(h=>r.Host==h || r.Host.EndsWith("."+h,StringComparison.OrdinalIgnoreCase)))
                    .Select(r=>new RouteView.AutoRow(r.Host,r,r.Web?RelatedInfo(r.Host,false,via):null));
            list.DrawAutomatic();
        }
        foreach(var list in lists)list.Changed+=()=>{foreach(var v in lists)v.DrawAutomatic();};
        var processes = f.Field("Имена процессов для временных групп", string.Join(Environment.NewLine, before.Processes), true);
        var probes = f.Field("Домены для проверки связей", string.Join(Environment.NewLine, before.ProbeHosts ?? []), true);

        foreach(Control control in f.Controls.Cast<Control>().Where(x=>x.TabIndex>=hiddenStart))
        { control.Tag=true;control.Visible=false; }
        refreshTrees=RoutingTrees(f,lists,savedBook,related);
        f.Section("Правила и приоритеты");
        var editor = new PolicyEditor(this, f, before.Policy ?? new TrafficPolicy());
        f.Section("Проверка маршрута");
        var trace = f.Check("Показывать последние маршруты TUN", current?.TraceRoutes == true);
        f.LabelLine("После подключения здесь появятся до 80 последних адресов и решений движка. История хранится в памяти до отключения.");
        var recent = f.Field("Маршруты активного туннеля", "", true);
        recent.ReadOnly = true;
        recent.Height = 115;
        void RefreshLog() => recent.Text = string.Join(Environment.NewLine, (systemTun?.RecentRoutes ?? []).Reverse()
            .Select(line => line.Replace("   proxy", "   VPN").Replace("   direct", "   Напрямую").Replace("   block", "   Блокировка")));
        RefreshLog();
        f.Add(PageButton("Обновить журнал")).Click += (_, _) => RefreshLog();
        editor.Preview(f, () => enabled, () => proxy.Values, () => direct.Values, () => enabled,
            () => fallback.SelectedIndex == 0, () => apps.Values, () => includes.Values);
        return () =>
        {
            var policy = editor.Result();
            var paths = apps.Values;
            if (paths.Intersect(includes.Values, StringComparer.OrdinalIgnoreCase).Any())
                throw new FormatException("Выберите один маршрут для каждой программы.");
            var parents=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            foreach(var view in new[]{apps,includes})
                foreach(var path in view.Values)
                    if(view.Parents.TryGetValue(path,out var parent) && view.Values.Contains(parent,StringComparer.OrdinalIgnoreCase))
                        parents[path]=parent;
            var independent=paths.Concat(includes.Values).Where(apps.Independent.Contains).ToArray();
            var value = new SystemTunSettings(routeProfile?.Name??"Auto", routeProfile?.Id??Guid.Empty, paths, dns.Text.Trim(), ipv6.Checked, false,
                    customMtu.Checked ? (int)mtu.Value : 0, backup.Text.Trim() == "" ? null : backup.Text.Trim(),
                    fallback.SelectedIndex == 0, includes.Values, TraceRoutes: trace.Checked, RetryOnce: retry.Checked, Stack: "mixed", DefaultDirect: fallback.SelectedIndex == 0,ProcessParents:parents.Count==0?null:parents,IndependentApps:independent.Length==0?null:independent,AppOwners:apps.Links.Export());
                try { _ = SystemTunSession.BuildConfig(value with { OutboundInterface=routeProfile?.Name??"Validation", Policy = policy }, Guid.NewGuid(), new JsonObject { ["tag"] = "proxy" }, 1235); }
                catch (ArgumentException) { throw new FormatException("Проверьте адрес DNS и пути к приложениям."); }
            var links=Lines(related).ToList();
            var directRules=direct.Values.ToList();var proxyRules=proxy.Values.ToList();
            var sharedSites=new Ownership(direct.Links.Export());
            PromoteShared(links,directRules,proxyRules,host=>throw new FormatException($"Для общего адреса {host} удалите обе связи и выберите Direct или Proxy."),sharedSites);
            var rules = json.DeepClone().AsObject();
            foreach (var (key, field) in new[] { ("proxyHosts", proxyRules.ToArray()), ("directHosts", directRules.ToArray()), ("relatedHosts", links.ToArray()), ("separateHosts", Lines(separate)) })
            {
                var lines = field;
                if (lines.Length == 0 && !rules.ContainsKey(key)) continue;
                rules[key] = key is "relatedHosts" or "separateHosts"
                    ? JsonSerializer.SerializeToNode(lines.Select(x => x.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)))
                    : JsonSerializer.SerializeToNode(lines);
            }
            try { _ = RoutingRuleEditor.Parse(rules.ToJsonString()); }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            { throw new FormatException("Проверьте домены, пары и совпадения между списками."); }
            var route = new DesktopRoutingSettings(JsonNode.DeepEquals(json, rules) ? before.Json : rules.ToJsonString(),
                observe.Checked, DesktopRoutingSettings.ValidateProcesses(Lines(processes)),
                Lines(probes).Length == 0 && before.ProbeHosts == null ? null : DesktopRoutingSettings.ValidateProbeHosts(Lines(probes)),
                proxy.Values.Length + direct.Values.Length > 0 || observe.Checked || Lines(processes).Length + Lines(probes).Length > 0, policy,sharedSites.Export());
            if (!preview && !SameSettings(value, current))
                SystemTunSettingsStore.Save(value, enabled);
            if (!SameSettings(route, before) || routingSettings == null) SetRoutingSettings(route);
            var removed=lists.SelectMany(v=>v.Removed).ToArray();
            savedBook.Forget(removed.Select(r=>r.Route).OfType<LearnedRoute>(),
                removed.Where(r=>r.Route==null).Select(r=>r.Value));
            foreach(var list in lists)
                foreach(var endpoint in list.PinnedEndpoints)savedBook.PinEndpoint(endpoint);
            rememberedTun = value;
            SetTunSettings(enabled ? value : null);
            if(enabled) ApplyLiveLists();
            UpdateModeLabel();
        };
    }
}
