using System.Net;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm : Form
{
    private readonly CatalogStore store = new(new WindowsUserProtector());
    private SubscriptionCatalog catalog = new();
    internal bool HasEmptyReleaseCatalog => catalog.Servers.Count == 0 && catalog.Sources.Count == 0;
    private string? catalogPath, corePath, coreHash;
    private EngineSettings engineSettings = new(EngineKind.Xray,Enum.GetValues<EngineKind>());
    private readonly CheckBox autoSubscriptions = new() { Text = "Автообновление", AutoSize = true, Margin = new(8, 8, 0, 0) };
    private DateTimeOffset nextSubscriptionRefresh;
    private bool dirty, busy, closing;
    private DesktopConnection? connection;
    private WindowsProxySession? systemProxy;
    private SystemTunSettings? tunSettings;
    private SystemTunSession? systemTun;
    private Guid learnedAdapter;
    private LearnedRoutes? learned;
    private LearnedRoutes Book(Guid adapter)
    {
        if(learned==null || learnedAdapter!=adapter)
        {
            learnedAdapter=adapter;
            learned=new LearnedRoutes(preview?Guid.Empty:adapter){Detection=detection};
        }
        return learned;
    }
    private string? tunServerId;
    private TunSwitch? tunSwitch;
    private DesktopConnection? tunOwner;
    private int tunPort;
    private IPEndPoint? tunEndpoint;
    private readonly List<Task> releasing=[];

    private void AdoptTransport(DesktopConnection next)
    {
        if(tunSwitch==null || next.Port is not int port)return;
        var endpoint=next.CurrentEndpoint;
        if(tunOwner!=next || tunPort!=port || !Equals(tunEndpoint,endpoint) || tunServerId!=next.CurrentServerId)
        {
            tunSwitch.Switch(port,next.Traffic);
            if(tunOwner!=null && tunOwner!=next)
                releasing.Add(tunOwner.DisposeAsync().AsTask());
            tunOwner=next;
            tunPort=port;
            tunEndpoint=endpoint;
        }
        tunServerId=next.CurrentServerId;
        foreach(var task in releasing.Where(t=>t.IsCompleted).ToArray())
        {
            if(task.IsFaulted)System.Diagnostics.Trace.TraceError(task.Exception!.GetType().Name);
            releasing.Remove(task);
        }
    }

    private async Task CloseTransports(DesktopConnection? current)
    {
        var gateway=tunSwitch;
        tunSwitch=null;
        var sessions=new[]{tunOwner,current}.OfType<DesktopConnection>().Distinct().ToArray();
        tunEndpoint=null;
        tunOwner=null;
        tunPort=0;
        try { if(gateway!=null)await gateway.DisposeAsync(); }
        finally
        {
            var pending=releasing.Concat(sessions.Select(s=>s.DisposeAsync().AsTask())).ToArray();
            releasing.Clear();
            await Task.WhenAll(pending);
        }
    }
    private DateTimeOffset lastTunRetry;
    private string[]? tunProxyHosts;
    private string[] tunDirectHosts=[];
    private bool tunStarting;
    private DesktopRoutingSettings? routingSettings;
    private CancellationTokenSource? operation;
    private ScanReport? testReport;
    private IReadOnlyDictionary<EngineKind, ScanReport> resultReports = new Dictionary<EngineKind, ScanReport>();
    private DirectNetworkBaseline? liveBaseline;
    private DirectNetworkBaseline? displayedDirectBaseline;
    private DateTimeOffset nextDeepRefresh=DateTimeOffset.MaxValue;
    private void ShowDeep(ServerRow item,string network,int priority)
    {
        var now=DateTimeOffset.UtcNow;
        var status=DeepRejections.Shared.Get(network,item.Id,priority,now);
        item.DeepRejected=status!=null;
        if(status==null)return;
        item.ForeColor=DashboardTheme.Priority(ServerDisplayState.Rejected);
        item.ToolTipText=$"Глубокая отбраковка · осталось {Math.Ceiling((status.Until-now).TotalMinutes)} мин\n{status.Reason}\n"+item.ToolTipText;
        var refresh=status.Until<now.AddMinutes(1)?status.Until:now.AddMinutes(1);
        if(refresh<nextDeepRefresh)nextDeepRefresh=refresh;
    }
    private Label? directMetricsLabel;
    private readonly Dictionary<string, LatencySample> liveLatencies = new();
    private readonly Dictionary<string, ServerMeasurement> liveMeasurements = new();
    private DateTimeOffset? testedAt;
    private DateTimeOffset nextResultExpiry=DateTimeOffset.MaxValue;
    private Dictionary<string, double> testScores = new();
    private bool testRunning;
    private readonly ScanRingProgress manualRingProgress = new(), automaticRingProgress = new();

    private readonly ServerList profiles = new();
    private readonly ToolTip tips = new();
    private readonly Label liveSpeedLabel = new() { AutoSize = true, Text = "Скорость: —" };
    private void ShowLiveSpeed(string source, SustainedSpeedProgress sample)
    {
        testCaption=(source=="Прямое соединение"?"Direct":source)+"\n"+(sample.Upload?"Исходящая":"Входящая");
        UpdateCaptions();
        if (sample.LiveMbps is not double rate || !double.IsFinite(rate)) return;
        liveSpeedLabel.Text = $"{source} · {(sample.Upload ? "Отдача" : "Загрузка")}: {rate:0.0} Мбит/с";
    }
    private readonly ComboBox sources = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260 };
    private bool restoring;
    private Func<Task>? afterOperation;
    private string testCaption="";
    private void UpdateCaptions()
    {
        bool opt=optimizing || optimizingId!=null;
        string top=opt?"Оптимизация":restoring?"Восстановление":connecting?"Подключение":
            recoverAt!=null?"Ожидание сети":connection?.Monitor!=null && connection.CurrentServerId==null?"Автовыбор":powerOperation?"Соединение":"";
        if(optimizing && statusText.Contains(" · "))top+="\n"+statusText;
        if(opt && optimizingId!=null)top+="\n"+catalog.Servers.FirstOrDefault(x=>x.Id==optimizingId)?.Name;
        if(!testRunning && !automaticTesting)testCaption="";
        if(testCaption=="" && !opt && (testRunning || automaticTesting))testCaption="Проверка…";
        powerButton.Labels(top,opt?"Тест":testCaption,systemTun!=null || systemProxy!=null);
    }
    private string statusText = "Готово";
    private string StatusText
    {
        get => statusText;
        set
        {
            statusText = value;
            UpdateCaptions();
            powerButton.AccessibleDescription = value;
        }
    }
    private readonly Label modeLabel = new();
    private void UpdateModeLabel() => modeLabel.Text = tunSettings is null
        ? "Режим прокси Windows. Системные маршруты не меняются."
        : "Режим TUN. Маршруты и DNS будут изменены при подключении.";
    private readonly Label coreLabel = new() { AutoSize = true, Text = "Ядро не выбрано" };
    private readonly Label proxyLabel = new() { AutoSize = true, Text = "Локальный SOCKS не запущен" };
    private readonly Label activeProfileLabel = new() { AutoSize = true, Text = "Активный профиль — нет" };
    private readonly Label selectionLabel = new() { AutoSize = true, Text = "Автовыбор — ожидает проверки" };
    private readonly Label baselineLabel = new() { AutoSize = true, Text = "Исходная сеть: ещё не измерена", MaximumSize = new(850, 0) };
    private readonly PowerButton powerButton = new();
    private readonly ToggleSwitch tunToggle = new("TUN");
    private readonly RouteDetection detection=new();
    private readonly ToggleSwitch detectToggle=new("Автоматическое\nопределение",8f){AccessibleName="Автоматическое определение"};
    private readonly ToggleSwitch autoToggle = new("AUTO");
    private readonly DashboardButton engineButton = new() {Visible=false};
    private TableLayoutPanel? dashboardRoot;
    private DashboardHero? dashboardHero;
    private Panel? dashboardEngineRow;
    private bool arrangingDashboard, powerOperation, automaticTesting, automaticCancelRequested, connecting;
    private readonly Dictionary<Control, ToolStripDropDown> toolPanels = new();
    private ToolStripDropDown? enginePopup=null;
    private ToolStripDropDown? priorityPopup;
    private bool autoMode = true, syncingDashboard;
    private readonly bool preview;
    private bool pendingTunChange, catalogLoadBlocked;
    private SystemTunSettings? pendingTun;
    private DesktopRoutingSettings? pendingRouting;
    private EngineSettings? pendingEngines;
    private (string Path, string Hash)? pendingCore;
    private string? savedServerId;
    private bool RestartRequired => pendingTests != null || pendingTunChange || pendingRouting is not null || pendingEngines is not null || pendingCore is not null;
    private static string DefaultCatalogPath => Path.Combine(
        PortableRegistry.DataDirectory, "catalog.seeker");
    private SystemTunSettings? rememberedTun;
    private string? renderedActive;
    private string? ActiveServerId => systemTun is not null
        ? tunOwner?.CurrentServerId ?? tunServerId ?? connection?.CurrentServerId
        : systemProxy is not null ? connection?.CurrentServerId : null;
    private bool renderedFresh;
    private string? previewActiveId;
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 1000 };

    public MainForm(string? initialPath, string? verifiedCore = null, string? verifiedHash = null, bool preview = false, bool resumeHandoff = false)
    {
        this.preview = preview;
        if (!preview) { preferences = UserOptions.Load(); engineSettings=EngineSettings.Load(); }
        DesktopConnection.Configure(preferences.Tests);
        nextSubscriptionRefresh = DateTimeOffset.UtcNow.AddMinutes(preferences.Refresh);
        if (!preview)
        {
            autoMode = LoadAutoMode();
            detection.Enabled=ReadPreference("RouteDetection")!="0";
            savedServerId = ReadPreference("SelectedServer");
            if (ReadPreference("DashboardSort")?.Split(',') is [var c, var d] &&
                int.TryParse(c, out int column) && column is >= 0 and <= 6 &&
                Enum.TryParse<ProfileSortDirection>(d, out var direction) && Enum.IsDefined(direction))
                profiles.Sort = new(column, direction);
        }
        try { routingSettings = preview ? DesktopRoutingSettings.Empty : DesktopRoutingSettings.Load(); }
        catch (Exception ex) when (ex is IOException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or FormatException or ArgumentException)
        { routingSettings = null; }
        try { tunSettings = preview ? null : SystemTunSettingsStore.Load(); }
        catch (Exception ex) when (ex is IOException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or FormatException or UnauthorizedAccessException)
        { tunSettings = null; }
        corePath = verifiedCore;
        coreHash = verifiedHash;
        Text = "Seeker";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        FormBorderStyle = FormBorderStyle.None;
        DoubleBuffered = true;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new(340, 260);
        Padding = new(ResizeBorder);
        Size = new(820, 588);
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = new Font("Segoe UI", 15);
        BackColor = DashboardTheme.Background;
        ForeColor = DashboardTheme.Text;
        try { rememberedTun = preview ? null : tunSettings ?? SystemTunSettingsStore.LoadRemembered(); }
        catch (Exception ex) when (ex is IOException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or FormatException or UnauthorizedAccessException)
        { rememberedTun = tunSettings; }
        var root = new DashboardFrame { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4,
            Padding = new(1), BackColor = DashboardTheme.Background };
        dashboardRoot = root;
        root.ColumnStyles.Add(new(SizeType.Percent, 100));
        root.RowStyles.Add(new(SizeType.Absolute, 40));
        root.RowStyles.Add(new(SizeType.Absolute, 224));
        root.RowStyles.Add(new(SizeType.Absolute, 0));
        root.RowStyles.Add(new(SizeType.Percent, 100));
        Controls.Add(root);

        root.Controls.Add(CreateTitleBar(), 0, 0);

        var hero = new DashboardHero { Dock = DockStyle.Fill, Margin = new(0) };
        dashboardHero = hero;
        hero.SetControls(powerButton, tunToggle, autoToggle, detectToggle);
        tips.SetToolTip(detectToggle,"Автоматическое определение маршрута в Xray TUN. При выключении сохранённые правила продолжают действовать.");
        root.Controls.Add(hero, 0, 2);

        var engineRow = new DashboardBackdropPanel { Dock = DockStyle.Fill, Margin = new(0) };
        dashboardEngineRow = engineRow;
        root.Controls.Add(engineRow, 0, 1);
        root.RowStyles[1].Height = 0;

        profiles.SelectedIndexChanged += (_, _) => UpdateControls();
        profiles.SortChanged += sort => WritePreference("DashboardSort", $"{sort.Column},{sort.Direction}");
        if (!preview)
        {
            try { profiles.ClosedGroups.UnionWith(System.Text.Json.JsonSerializer.Deserialize<string[]>(ReadPreference("ClosedSources")??"[]")??[]); }
            catch (System.Text.Json.JsonException) { }
        }
        profiles.RowMenuRequested += ShowServerMenu;
        profiles.MouseClick += (_, e) =>
        {
            var hit = profiles.HitTest(e.Location);
            if (hit.Row is not { } row) return;
            if (row.Header)
            {
                if (e.Button==MouseButtons.Left)
                {
                    profiles.ToggleGroup(row.Id);
                    WritePreference("ClosedSources",System.Text.Json.JsonSerializer.Serialize(profiles.ClosedGroups));
                }
                return;
            }
        };
        profiles.MouseDoubleClick += (_,e)=>
        {
            var hit=profiles.HitTest(e.Location);
            if(e.Button==MouseButtons.Left && hit.Column!=0 && hit.Row is {Header:false} row)
                Run(()=>SelectDashboardServerAsync(row.Id));
        };
        profiles.ViewportChanged += (_, _) => priorityPopup?.Close();
        profiles.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter && SelectedId is { } id)
            { e.Handled = true; Run(() => SelectDashboardServerAsync(id)); }
        };
        var serverSurface = new DashboardListSurface { Dock = DockStyle.Fill, Margin = new(8, 0, 8, 4), Padding = new(1) };
        profiles.Margin = new(0);
        serverSurface.Controls.Add(profiles);
        root.Controls.Add(serverSurface, 0, 3);
        StatusText = statusText;

        autoSubscriptions.Checked = !preview && LoadAutoSubscriptions();
        autoSubscriptions.CheckedChanged += (_, _) =>
        {
            if (preview) return;
            Seeker.Core.PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker", "AutoSubscriptions",
                autoSubscriptions.Checked ? 1 : 0, Microsoft.Win32.RegistryValueKind.DWord);
            nextSubscriptionRefresh = DateTimeOffset.UtcNow.AddMinutes(preferences.Refresh);
        };
        powerButton.TestRequested += (_, _) =>
        {
            if (testRunning) { operation?.Cancel(); return; }
            if (automaticTesting)
            {
                automaticCancelRequested = true;
                connection?.CancelAutomaticScan();
                return;
            }
            Run(()=>SelectedId is {} id?SpeedBatchAsync([id]):TestAsync());
        };
        powerButton.Click += (_, _) =>
        {
            if(busy){
                recoverAt=null;afterOperation=null;
                if(testRunning && !optimizing && optimizingId==null)
                    afterOperation=()=>{Run(async()=>{if(connection!=null)await DisconnectAsync();else if(autoMode)await AutoAsync();else await ConnectAsync();});return Task.CompletedTask;};
                operation?.Cancel();return;
            }
            Run(async () =>
            {
            powerOperation = true;
            UpdateControls();
            try
            {
                if (connection is not null)
                {
                    bool again=RestartRequired;
                    var server=connection.CurrentServerId;
                    recoverAt=null;
                    await DisconnectAsync();
                    if(again && !closing)
                    {
                        try { await ResumeConnection(server); }
                        finally { if(autoMode && connection==null && operation?.IsCancellationRequested!=true) ScheduleRecovery(server); }
                    }
                }
                else if (recoverAt!=null) { recoverAt=null; StatusText="Восстановление отменено."; }
                else if (Definitions().Count == 0) StatusText = "Нет доступных движков.";
                else if (!autoMode && SelectedId is null) Notice("Выберите сервер или включите AUTO.");
                else if (autoMode) await AutoAsync();
                else await ConnectAsync();
            }
            finally { powerOperation = false; }
            });
        };
        detectToggle.CheckedChanged += (_, _) =>
        {
            if(syncingDashboard)return;
            detection.Enabled=detectToggle.Checked;
            WritePreference("RouteDetection",detection.Enabled?"1":"0");
        };
        autoToggle.CheckedChanged += (_, _) =>
        {
            if (syncingDashboard) return;
            bool next = autoToggle.Checked;
            Run(async () =>
            {
                autoMode = next;
                if(!next && connection==null) recoverAt=null;
                SaveAutoMode();
                if (connection is null) return;
                string? current = connection.CurrentServerId ?? tunServerId;
                if(systemTun!=null && tunSwitch!=null && current!=null)
                {
                    if(next)await AutoAsync(true);
                    else await SelectDashboardServerAsync(current);
                    return;
                }
                await DisconnectAsync();
                if (current is not null) SelectDashboardRow(current);
                if (next) await AutoAsync();
                else await ConnectAsync();
            });
        };
        tunToggle.CheckedChanged += (_, _) =>
        {
            if (syncingDashboard) return;
            bool next = tunToggle.Checked;
            Run(() =>
            {
                if(next && rememberedTun==null)
                    rememberedTun=new SystemTunSettings(routeProfile?.Name??"Auto",routeProfile?.Id??Guid.Empty,[]);
                SystemTunSettingsStore.Save(next ? rememberedTun : null);
                SetTunSettings(next ? rememberedTun : null);
                UpdateModeLabel();
                StatusText = next ? "TUN включён для следующего подключения." : "Режим TUN выключен.";
                return Task.CompletedTask;
            });
        };
        timer.Tick += (_, _) =>
        {
            UpdateConnectionStatus();
            if(!preview && !busy && !closing && !automaticTesting && (Volatile.Read(ref networkChanged)!=0 ||
                Environment.TickCount64-checkedRoute>(pcDeferred || string.IsNullOrEmpty(routeProfile?.ProfileKey)?15000:60000)) &&
                Environment.TickCount64-checkedRoute>2500)
                Run(async ()=>{ await PrepareRoute(false,true); });
            else CheckDirectSession();
            string? active = ActiveServerId;
            bool fresh = testedAt is { } at && DateTimeOffset.UtcNow - at < TimeSpan.FromMinutes(10);
            if (DateTimeOffset.UtcNow>=nextDeepRefresh || active != renderedActive || !testRunning && !automaticTesting && (DateTimeOffset.UtcNow>=nextResultExpiry || fresh != renderedFresh || rowTests.Any(pair =>
                pair.Value.Full is not null && DateTimeOffset.UtcNow - pair.Value.FullAt >= TimeSpan.FromMinutes(10)
                && profiles.Find(pair.Key)?.ScoreText is { } shown && shown != "—"))) Render();
            UpdateControls();
            if (autoSubscriptions.Checked && !busy && !closing && catalog.Sources.Count > 0 &&
                DateTimeOffset.UtcNow >= nextSubscriptionRefresh)
                Run(() => RefreshSubscriptionsAsync(true));
        };
        if (!preview) timer.Start();
        if(!preview)
        {
            ConnectionOptimizer.SetProfileScope("");
            TuningHistory.Persist=SaveOutcome;
            System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged+=RouteChanged;
            Disposed+=(_,_)=>System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged-=RouteChanged;
        }
        FormClosing += OnClosing;
        Shown += (_, _) =>
        {
            if(!preview || RestoreMessage!=0)EnsureTrayIcon();
            if (preview) return;
            _ = PrimeProcessGraph();
            if (initialPath is not null) Run(async () =>
            {
                LoadCatalog(initialPath);
                restoring=preferences.ConnectLast || resumeHandoff;
                Render();
                await PrepareRoute(false);
                operation!.Token.ThrowIfCancellationRequested();
                if(resumeHandoff || preferences.ConnectLast && (preferences.AlwaysConnect || ReadPreference("ConnectionIntent")=="1"))
                    await ResumeConnection(resumeHandoff?savedServerId:ReadPreference("LastConnected")??savedServerId,resumeHandoff,preferences.StartupFallback);
            });
            else Run(async () =>
            {
                string path = ReadPreference("CatalogPath") ?? DefaultCatalogPath;
                if (!File.Exists(path)) path = DefaultCatalogPath;
                if (File.Exists(path))
                {
                    try { LoadCatalog(path); }
                    catch { catalogLoadBlocked = true; throw; }
                }
                else catalogPath = DefaultCatalogPath;
                restoring=preferences.ConnectLast || resumeHandoff;
                Render();
                await PrepareRoute(false);
                operation!.Token.ThrowIfCancellationRequested();
                if (resumeHandoff || preferences.ConnectLast && (preferences.AlwaysConnect || ReadPreference("ConnectionIntent")=="1"))
                {
                    var id=resumeHandoff ? savedServerId : ReadPreference("LastConnected") ?? savedServerId;
                    await ResumeConnection(id,resumeHandoff,preferences.StartupFallback);
                }
                operation!.Token.ThrowIfCancellationRequested();
            });
        };
        if (preview) PopulatePreview();
        Render();
        ClientSizeChanged += (_, _) => { CloseDashboardPopups(); ArrangeDashboard(); };
        Resize += (_, _) => powerButton.UpdateAnimation();
        ArrangeDashboard();
    }

    private void ArrangeDashboard()
    {
        if (arrangingDashboard || dashboardRoot is not { } root || dashboardHero is not { } hero ||
            dashboardEngineRow is not { } engineRow || ClientSize.Width <= 0 || ClientSize.Height <= 0) return;
        int rowMinimum = Math.Max(24, (int)Math.Round(32 * DeviceDpi / 96d));
        int available = ClientSize.Height - Padding.Vertical - 2 - 40 - 6;
        int heroHeight = Math.Clamp((int)Math.Round(ClientSize.Height * .34), 42,
            Math.Max(42, Math.Min(260, available - profiles.HeaderHeight - 2 * rowMinimum)));
        arrangingDashboard = true;
        root.SuspendLayout();
        hero.SuspendLayout();
        try
        {
            if (root.RowStyles[2].Height != heroHeight) root.RowStyles[2].Height = heroHeight;
            hero.SetPowerSize(heroHeight - 4);
        }
        finally
        {
            root.ResumeLayout(true);
            hero.ResumeLayout(true);
            hero.PlaceControls();
            arrangingDashboard = false;
        }
    }

    internal void VerifyResponsiveLayout()
    {
        foreach (var size in new[] { new Size(820, 588), new Size(560, 500), new Size(1100, 720), new Size(490, 440) })
        {
            ClientSize = size;
            Application.DoEvents();
            if (powerButton.Width != powerButton.Height || powerButton.Height <= 0)
                throw new InvalidOperationException("Неверный размер кнопки питания.");
            var power = powerButton.RectangleToScreen(powerButton.ClientRectangle);
            var tun = tunToggle.RectangleToScreen(tunToggle.ClientRectangle);
            var auto = autoToggle.RectangleToScreen(autoToggle.ClientRectangle);
            if (power.IntersectsWith(tun) || power.IntersectsWith(auto))
                throw new InvalidOperationException("Элементы управления перекрываются.");
            if (profiles.ScrollOffset < 0 || profiles.Width <= 0 || profiles.Height <= 0)
                throw new InvalidOperationException("Таблица не помещается в окно.");
            if (directMetricsLabel is not { Parent: { } title } metrics || metrics.Width < 60 ||
                title.Controls.OfType<DashboardCaptionButton>().Any(c => c.Bounds.IntersectsWith(metrics.Bounds)) ||
                title.Controls.OfType<DashboardIcon>().Any(c => c.Bounds.IntersectsWith(metrics.Bounds)))
                throw new InvalidOperationException("Показатели прямого соединения перекрывают заголовок.");
            if (ResizeHit(new(1, 1)) != 13 || ResizeHit(new(ClientSize.Width - 2, 1)) != 14 ||
                ResizeHit(new(1, ClientSize.Height - 2)) != 16 ||
                ResizeHit(new(ClientSize.Width - 2, ClientSize.Height - 2)) != 17 ||
                ResizeHit(new(ClientSize.Width / 2, ClientSize.Height / 2)) != 0)
                throw new InvalidOperationException("Неверные границы изменения размера.");
        }
        var many = Enumerable.Range(0, 60).Select(i => new ServerRow(i.ToString())
        { NameText = new string('W', 250), PriorityText = "10", ScoreText = "100" }).ToList();
        profiles.SetRows(many, "0");
        if (!profiles.ScrollVisible || profiles.HitTest(new Point(profiles.ClientSize.Width - 1, 5)).Row is not null)
            throw new InvalidOperationException("Прокрутка должна оставаться внутри таблицы.");
        profiles.SelectRow("59");
        if (profiles.ScrollOffset <= 0) throw new InvalidOperationException("Выбранная строка не прокручивается в область просмотра.");
    }

    internal void PopulateScrollPreview()
    {
        var rows = Enumerable.Range(0, 40).Select(i => new ServerRow(i.ToString())
        {
            PriorityText = (10 - i % 11).ToString(),
            NameText = new[] { "Латвия", "Швеция", "Эстония", "Нидерланды", "Германия" }[i % 5] + $" #{i + 1}",
            ScoreText = (98 - i).ToString(),
            ForeColor = DashboardTheme.Priority(i == 0 ? ServerDisplayState.Active : ServerDisplayState.Working)
        }).ToList();
        profiles.SetRows(rows, "0");
    }

    private void PopulatePreview()
    {
        string[] names = ["Швеция", "Латвия", "Германия", "Финляндия", "Нидерланды", "Франция"];
        var servers = names.Select((name, i) => XraySubscriptionImporter.FromLink(
            $"vless://11111111-2222-4333-8444-555555555555@example.com:{440 + i}?security=tls#{Uri.EscapeDataString(name)}")).ToArray();
        catalog = new();
        catalog.Replace(servers);
        for (int i = 0; i < servers.Length; i++)
            catalog.SetPreferences(servers[i].Id, new(i != 5, new[] { 10, 9, 8, 6, 5, 0 }[i]));
        var now = DateTimeOffset.UtcNow;
        var measurements = servers.Take(4).Select((s, i) => new ServerMeasurement(s.Id, now, i != 3,
            40, 1, 50, i == 3 ? 0 : 1, 0, DownloadMbps: 92-i*9, UploadMbps: 38-i*4, UdpReachable: i != 3, RejectionReason: i == 3 ? "Сервер отбракован" : null)).ToArray();
        testReport = new(measurements, servers.Take(4).ToDictionary(s => s.Id, _ => new LatencySample(40, 3, 3)));
        testScores = servers.Take(4).Select((s, i) => (s.Id, Score: new[] { 98d, 94, 91, 72 }[i]))
            .ToDictionary(x => x.Id, x => x.Score);
        testedAt = now;
        previewActiveId = servers[0].Id;
        powerButton.PreviewProgress = 1;
        ShowBaseline(new DirectNetworkBaseline(now, 24, null, 92.4, 38.1));
    }

    protected override bool ShowWithoutActivation => previewActiveId is not null;

    private async void Run(Func<Task> action)
    {
        if(restoring && busy && !closing){afterOperation=()=>{Run(action);return Task.CompletedTask;};operation?.Cancel();return;}
        if (busy || closing) return;
        busy = true;
        operation = new CancellationTokenSource();
        UpdateControls();
        try { await action(); }
        catch (OperationCanceledException) { StatusText = "Операция отменена."; }
        catch (Exception ex)
        {
            StatusText = ex switch
            {
                SystemTunException tun => tun.Message,
                FormatException => "Неверный или неподдерживаемый формат конфигурации.",
                SubscriptionDownloadException => "Не удалось загрузить подписку. Проверьте адрес и доступность.",
                ArgumentException => "Проверьте введённые данные. Подписка уже может быть добавлена.",
                _ => "Операция не выполнена. Проверьте доступ к файлу, ядру или сети."
            };
        }
        finally
        {
            restoring=false;
            operation.Dispose();
            operation = null;
            busy = false;
            Render();
            if(afterOperation is {} next){afterOperation=null;if(!closing)await next();}
        }
    }

    private void Render()
    {
        var now=DateTimeOffset.UtcNow;
        if(!testRunning && !automaticTesting)
        {
            foreach(var id in rowTests.Where(p=>now-p.Value.At>=TimeSpan.FromMinutes(10)).Select(p=>p.Key).ToArray())
                rowTests.Remove(id);
            if(testedAt is {} time && now-time>=TimeSpan.FromMinutes(10))
            {
                testReport=null;resultReports=new Dictionary<EngineKind,ScanReport>();
                testScores.Clear();testedAt=null;
            }
        }
        nextResultExpiry=DateTimeOffset.MaxValue;
        if(testedAt is {} stamp && stamp.AddMinutes(10)>now)nextResultExpiry=stamp.AddMinutes(10);
        foreach(var result in rowTests.Values)
            if(result.At.AddMinutes(10)>now && result.At.AddMinutes(10)<nextResultExpiry)
                nextResultExpiry=result.At.AddMinutes(10);
        string? selected = SelectedId;
        string? active = previewActiveId ?? ActiveServerId;
        if (active is not null && active != renderedActive) selected = active;
        renderedActive = active;
        renderedFresh = testedAt is { } at && DateTimeOffset.UtcNow - at < TimeSpan.FromMinutes(10);

        var measurements = testReport?.Measurements.ToDictionary(m => m.ServerId) ?? new();
        var rows = catalog.Servers.Select(server =>
        {
            var pref = catalog.GetPreferences(server.Id);
            LatencySample? latency = null;
            testReport?.Latencies.TryGetValue(server.Id, out latency);
            measurements.TryGetValue(server.Id, out var measurement);
            if(rowOverrides.Contains(server.Id)) { latency=null; measurement=null; }
            if (!(automaticTesting && (measurement!=null || latency!=null || history.ContainsKey(server.Id))) &&
                (replacing.Contains(server.Id) || ((automaticTesting || testRunning) && testReport==null)))
            {
                liveLatencies.TryGetValue(server.Id,out latency);
                liveMeasurements.TryGetValue(server.Id,out measurement);
            }
            double? score = rowOverrides.Contains(server.Id) ? null : testScores.TryGetValue(server.Id, out double value) ? value :
                measurement is { RejectionReason: null, SpeedMeasured: true } && liveBaseline!=null ? ProfileQuality.Explain(measurement,liveBaseline,true).Total + ServerPriority.Bonus(server.Id,Priorities()) : null;
            return (server, pref, latency, measurement, score);
        });
        var displayRows = new List<ServerRow>();
        var deepNetwork=preview?"":ConnectionOptimizer.Network;
        nextDeepRefresh=DateTimeOffset.MaxValue;

        foreach (var row in rows)
        {
            var item = new ServerRow(row.server.Id);
            FillDashboardItem(item, row.server, row.pref, row.latency, row.measurement, row.score, active);
            if (rowTests.TryGetValue(item.Id, out var result))
                ApplyRowResult(item, row.server, row.pref, active, result);
            if (tuningDetails.TryGetValue(item.Id,out var note)) item.ToolTipText += "\n"+note;
            if(HealthHint(item.Id) is {Length:>0} hint)
            {
                item.NameText=(TuningHistory.Read(item.Id).Losses>=2?"[!] ":"[?] ")+item.NameText;
                item.ToolTipText+="\n"+hint;
            }
            if(failedProfile==item.Id && item.Id!=active)
            {
                item.ForeColor=DashboardTheme.Priority(ServerDisplayState.Rejected);
                item.ToolTipText="Последняя попытка подключения не удалась.\n"+item.ToolTipText;
            }
            ShowDeep(item,deepNetwork,row.pref.Priority);
            // A historical rejection must never hide the currently connected server.
            if (item.Id == active)
            {
                item.IsActive = true;
                item.DeepRejected = false;
                item.ForeColor = DashboardTheme.Priority(ServerDisplayState.Active);
                item.ToolTipText = "Активный сервер\n" + item.ToolTipText;
            }
            displayRows.Add(item);

        }
        if (!preview)
        {
            var byId=displayRows.ToDictionary(r=>r.Id);
            displayRows=[];
            foreach (var group in catalog.Groups())
            {
                var title=GroupTitle(group.Key,group.Name);
                displayRows.Add(new ServerRow(group.Key){Group=group.Key,NameText=$"{title}   ·   {group.Ids.Length}",ToolTipText=title});
                foreach (var id in group.Ids)
                {
                    var item=byId[id];
                    item.Group=group.Key;
                    if(HealthHint(item.Id) is {Length:>0} hint)
            {
                item.NameText=(TuningHistory.Read(item.Id).Losses>=2?"[!] ":"[?] ")+item.NameText;
                item.ToolTipText+="\n"+hint;
            }
            displayRows.Add(item);
                }
            }
        }
        profiles.SetRows(displayRows, displayRows.Any(r => r.Id == selected) ? selected : null);
        sources.Items.Clear();
        foreach (var source in catalog.Sources) sources.Items.Add(new SourceItem(source.Id, source.Url.IdnHost));
        if (sources.Items.Count > 0) sources.SelectedIndex = 0;
        Text = "Seeker" + (catalogPath is null ? "" : " — " + Path.GetFileName(catalogPath)) + (dirty ? " *" : "");
        coreLabel.Text = "Движок " +
            EngineSettings.Name(connection?.CurrentEngine ?? engineSettings.Manual);
        UpdateControls();
    }

    private void FillDashboardItem(ServerRow item, ImportedServer server, ServerPreferences pref,
        LatencySample? latency, ServerMeasurement? measurement, double? score, string? active, DateTimeOffset? rowTime = null)
    {
        bool fresh = testRunning || automaticTesting || (rowTime ?? testedAt) is { } at && DateTimeOffset.UtcNow - at < TimeSpan.FromMinutes(10);
        bool missingReference = measurement is { Reachable: true, RejectionReason:
            "Нет прямого эталона скорости" or "Нет прямого эталона задержки" };
        bool hasTest = fresh && !missingReference && (latency is not null || measurement is not null);
        bool rejected = measurement is { RejectionReason: not null } ||
            measurement is { Reachable: false } || latency is { Attempts: > 0, Successes: 0 };
        var state = DashboardPresentation.State(pref.Enabled, server.Id == active, hasTest, rejected);
        string priorityText = pref.Enabled ? pref.Priority.ToString() : "–";
        var values = ProfileColumns.Values(server, pref, latency, measurement, score, fresh ? testedAt : null);
        string scoreText = fresh && !missingReference ? ProfileColumns.Score(score) : "—";
        item.PriorityText = priorityText;
        item.NameText = server.Name;
        item.ScoreText = scoreText;
        item.Score = scoreText == "—" ? null : score ?? (double.TryParse(scoreText, out var n) ? n : null);
        item.Ping = latency?.MedianMs ?? (measurement is { LatencyAvailable: true } ? measurement.LatencyMs : null);
        item.Download = measurement?.DownloadMbps;
        item.Upload = measurement?.UploadMbps;
        var step=automaticTesting && (measurement!=null || latency!=null) ? ProbeStep.None : runningSteps.GetValueOrDefault(item.Id);
        item.Details=TestCells(latency,measurement,step);
        item.ForeColor = DashboardTheme.Priority(state);
        item.ToolTipText = state switch
        {
            ServerDisplayState.Disabled => "Сервер отключён",
            ServerDisplayState.Untested when fresh && missingReference =>
                $"Сервер ответил. {measurement!.RejectionReason}. Повторите Test.",
            ServerDisplayState.Untested => "Нет актуального теста",
            ServerDisplayState.Rejected => measurement?.RejectionReason ?? "Сервер отбракован",
            ServerDisplayState.Active => "Активный сервер",
            _ => "Сервер работает"
        };
        if(latency is {SiteCount:>0,PairedDirectMs:double reference})
            item.ToolTipText+=$"\nПлощадок VPN — {latency.SiteCount}. Прямой эталон — {reference:0} мс.";
        if(measurement!=null) item.ToolTipText+="\nIP — совпадение внешнего адреса при двух подключениях к одному сервису. UDP — DNS через прокси.";
        item.ToolTipText+=TestHint(latency,measurement,step);
        if (measurement is { FailedSites: not CheckSites.None } && fresh)
            item.ToolTipText += "\nДважды не получен успешный ответ — " + measurement.FailedSites;
        if (measurement?.MeasuredSite is { } testedSite && fresh)
            item.ToolTipText += $"\nЗамер ↓ {TestRegions.Label(testedSite)} / ↑ {(measurement.UploadSite is {} upSite ? TestRegions.Label(upSite) : "—")}";

    }

    private string? SelectedId => profiles.SelectedRow?.Id;
    private Dictionary<string, int> Priorities() => catalog.Servers.ToDictionary(s => s.Id,
        s => catalog.GetPreferences(s.Id).Priority, StringComparer.Ordinal);
    private void UpdateControls()
    {
        if (IsDisposed) return;
        refreshLearned?.Invoke();
        RefreshPageActions(); RefreshDirectPage();
        syncingDashboard = true;
        try
        {
            tunToggle.Checked = (pendingTunChange ? pendingTun : tunSettings) is not null;
            autoToggle.Checked = autoMode;
            detectToggle.Checked = detection.Enabled;
            tunToggle.Enabled = !busy;
            autoToggle.Enabled = !busy || restoring;
            powerButton.Enabled = !busy || operation!=null;
            powerButton.TestCancels = (testRunning && !optimizing && optimizingId==null) || automaticTesting;
            bool connected = previewActiveId is not null || systemTun is not null || systemProxy is not null;
            powerButton.VisualState = testRunning || automaticTesting || powerOperation || connecting
                ? PowerVisualState.Working : connected ? PowerVisualState.On : PowerVisualState.Off;
            if(!preferences.Restore && !autoMode) recoverAt=null;
            powerButton.RestartRequired = RestartRequired && connection is not null;
            UpdateCaptions();
        }
        finally { syncingDashboard = false; }
    }

    private void Changed(bool changed = true)
    {
        if (!changed) { dirty = false; return; }
        connection?.UpdateCatalog(catalog);
        dirty = true;
        if (preview) { dirty = false; return; }
        if (catalogLoadBlocked) { StatusText = "Каталог не сохранён. Откройте исправный каталог."; return; }
        try
        {
            catalogPath ??= DefaultCatalogPath;
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(catalogPath))!);
            store.Save(catalogPath, catalog);
            WritePreference("CatalogPath", catalogPath);
            dirty = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            StatusText = "Не удалось автоматически сохранить каталог.";
            MessageBox.Show(this, "Не удалось сохранить каталог. Проверьте доступ к файлу.", "Seeker", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private static bool LoadAutoMode()
    {
        try { return (int)(Seeker.Core.PortableRegistry.GetValue(@"HKEY_CURRENT_USER\Software\Seeker", "AutoMode", 1) ?? 1) != 0; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidCastException) { return true; }
    }

    private static string? ReadPreference(string name)
    {
        try { return Seeker.Core.PortableRegistry.GetValue(@"HKEY_CURRENT_USER\Software\Seeker", name, null) as string; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { return null; }
    }

    private void WritePreference(string name, string value)
    {
        if (preview) return;
        try { Seeker.Core.PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker", name, value); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        { StatusText = "Не удалось сохранить параметры окна."; }
    }

    private void SaveAutoMode()
    {
        if (preview) return;
        Seeker.Core.PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker", "AutoMode", autoMode ? 1 : 0,
            Microsoft.Win32.RegistryValueKind.DWord);
    }

    private void SetTunSettings(SystemTunSettings? settings)
    {
        if (connection is not null)
        {
            pendingTunChange = !SameSettings(tunSettings, settings);
            pendingTun = pendingTunChange ? settings : null;
        }
        else tunSettings = settings;
        UpdateControls();
    }

    private static bool SameSettings<T>(T a, T b) =>
        System.Text.Json.JsonSerializer.Serialize(a) == System.Text.Json.JsonSerializer.Serialize(b);

    private void ShowToolPanel(Control anchor, string name)
    {
        if (!toolPanels.TryGetValue(anchor, out var popup))
        {
            var menu = new ContextMenuStrip { AutoClose = false, AccessibleName = name };
            StyleMenu(menu);
            popup = menu;
            toolPanels.Add(anchor, menu);
            string[] labels = ["Ссылка", "QR-код", "Файл"];
            foreach (var label in labels)
            {
                var item = menu.Items.Add(label);
                item.Click += (_, _) =>
                {
                    menu.Close();
                    OpenCommand(label);
                };
            }
        }
        if (popup.Visible) { popup.Close(); return; }
        CloseDashboardPopups();
        var point = anchor.PointToScreen(new Point(0, anchor.Height + 1));
        point.X = Math.Min(point.X, PointToScreen(new Point(ClientSize.Width - ResizeBorder, 0)).X - popup.GetPreferredSize(Size.Empty).Width);
        popup.Show(point);
    }

    private void OpenCommand(string label)
    {
        if (settingsPage != null)
        {
            if (pageCommand == label) return;
            if (!LeavePage()) return;
        }
        try
        {
            if (label == "Настройки") ShowSettingsPage();
            else ShowPage(label, f => ImportPage(f, label), true);
        }
        catch (Exception) when (!preview)
        { MessageBox.Show(this, "Не удалось открыть раздел «" + label + "». Проверьте доступ к настройкам.", "Seeker"); }
    }

    private string? failedProfile;
    private void Notice(string message)
    {
        StatusText=message;
        if(!preview && Visible && !closing)
            tips.Show(message,powerButton,0,powerButton.Height,6000);
    }
    private void SelectDashboardRow(string id) => profiles.SelectRow(id);

    private async Task SelectDashboardServerAsync(string id)
    {
        if (!catalog.Servers.Any(s => s.Id == id) || !catalog.GetPreferences(id).Enabled) return;
        autoMode = false;
        SaveAutoMode();
        savedServerId = id;
        WritePreference("SelectedServer", id);
        if (connection?.CurrentServerId == id && connection.Monitor is null) return;
        SelectDashboardRow(id);
        if(connection is {CanSwitchSelected:true} selected && systemProxy!=null && systemTun==null)
        {
            var target=catalog.Servers.First(s=>s.Id==id);
            try
            {
                if(await selected.SwitchSelectedAsync(target,operation!.Token))
                {
                    WritePreference("ConnectionIntent","1");
                    failedProfile=null;
                    StatusText="Переключено на "+target.Name;
                    return;
                }
                Notice("Не удалось переключиться на "+target.Name+". Прежнее соединение сохранено.");
            }
            finally
            {
                if(selected.CurrentServerId is {} current)
                {
                    savedServerId=current;
                    WritePreference("SelectedServer",current);
                    SelectDashboardRow(current);
                }
            }
            return;
        }
        if(connection!=null && systemTun!=null && tunSwitch!=null)
        {
            var previous=connection;
            try { await ConnectAsync(id,true); }
            finally
            {
                if(connection==previous)
                {
                    autoMode=previous.Monitor!=null;
                    SaveAutoMode();
                    if(previous.CurrentServerId is {} oldId)
                    {
                        savedServerId=oldId;
                        WritePreference("SelectedServer",oldId);
                        SelectDashboardRow(oldId);
                    }
                }
            }
            return;
        }
        if (connection is not null) await DisconnectAsync();
        await ConnectAsync(id);
    }

    private void ShowPriorityStrip(string id)
    {
        if (busy || !catalog.Servers.Any(s => s.Id == id) || !profiles.TryGetRowBounds(id, out var row)) return;
        priorityPopup?.Close();
        var pref = catalog.GetPreferences(id);
        int height = Math.Min(row.Height - 2, Math.Max(20, 26 * DeviceDpi / 96));
        if (height <= 0) return;
        var strip = new PriorityStrip(pref.Enabled ? pref.Priority : -1) { Size = new(row.Width, height) };
        var popup = new ToolStripDropDown { AutoClose = true, Padding = new(0), Margin = new(0),
            BackColor = DashboardTheme.Background, AutoSize = false, Size = strip.Size };
        popup.Items.Add(new ToolStripControlHost(strip) { AutoSize = false, Size = strip.Size,
            Padding = new(0), Margin = new(0) });
        priorityPopup = popup;
        popup.Closed += (_, _) =>
        {
            if (priorityPopup == popup) priorityPopup = null;
            dashboardRoot?.Invalidate(true);
            // Closing continues to use the dropdown after Closed is raised.
            if (IsHandleCreated && !IsDisposed) BeginInvoke(new Action(popup.Dispose));
            else popup.Dispose();
        };
        strip.Cancelled += () => popup.Close();
        strip.Chosen += value =>
        {
            popup.Close();
            Run(() => { ApplyDashboardPriority(id, value); return Task.CompletedTask; });
        };
        popup.Show(profiles, new Point(row.Left, row.Top + (row.Height - height) / 2));
        strip.Focus();
    }

    private void ApplyDashboardPriority(string id, int value)
    {
        if (value is < -1 or > 10 || !catalog.Servers.Any(s => s.Id == id)) return;
        var pref = catalog.GetPreferences(id);
        bool enabled = value >= 0;
        int level = enabled ? value : pref.Priority;
        if (pref.Enabled == enabled && pref.Priority == level) return;
        if(enabled && level>=ServerPriority.QualityExemption)DeepRejections.Shared.Reset(ConnectionOptimizer.Network,id,true);
        catalog.SetPreferences(id, pref with { Enabled = enabled, Priority = enabled ? level : pref.Priority });
        DesktopConnection.ClearScores();
        connection?.UpdateCatalog(catalog);
        if (testReport is not null)
            testScores = new(new ServerSelectionPolicy { Adaptive=true, SoftQuality = true }.Select(testReport.Measurements,
                null, DateTimeOffset.UtcNow, null, priorities: Priorities(), baseline: testReport.Baseline).Scores);
        Changed();
        Render();
    }


    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            if (resizeFilter is not null) Application.RemoveMessageFilter(resizeFilter);
            windowMenu?.Dispose();
            foreach (var popup in toolPanels.Values) popup.Dispose();
            enginePopup?.Dispose();
            timer.Dispose();
        }
        base.Dispose(disposing);
    }

    internal void VerifyPopupInteractions()
    {
        profiles.SelectRow(previewActiveId!);
        var before = SelectedId;
        var rowPoint=(IntPtr)(((profiles.HeaderHeight+10)<<16)|105);
        SendMessage(profiles.Handle,0x0201,(IntPtr)1,rowPoint);
        if(SelectedId!=null)throw new InvalidOperationException("Repeated click must deselect");
        Render();
        if(SelectedId!=null)throw new InvalidOperationException("Render restored selection");
        profiles.SelectRow(before!);
        if (profiles.Find(before!)?.Details[2] != "Да") throw new InvalidOperationException("IP status");
        var header = (IntPtr)((10 << 16) | 105);
        foreach (var direction in new[] { ProfileSortDirection.Descending, ProfileSortDirection.Ascending, ProfileSortDirection.None })
        {
            SendMessage(profiles.Handle, 0x0201, (IntPtr)1, header);
            SendMessage(profiles.Handle, 0x0202, IntPtr.Zero, header);
            Application.DoEvents();
            if (profiles.Sort.Column != 1 || profiles.Sort.Direction != direction || SelectedId != before)
                throw new InvalidOperationException($"Header sorting: {profiles.Sort}");
        }
        var point = (IntPtr)(((profiles.HeaderHeight + profiles.RowPitch + 10) << 16) | 14);
        SendMessage(profiles.Handle, 0x0201, (IntPtr)1, point);
        SendMessage(profiles.Handle, 0x0202, IntPtr.Zero, point);
        Application.DoEvents();
        if (priorityPopup != null || SelectedId != before) throw new InvalidOperationException("Priority left click");
        SendMessage(profiles.Handle, 0x0204, (IntPtr)2, point);
        SendMessage(profiles.Handle, 0x0205, IntPtr.Zero, point);
        Application.DoEvents();
        if (serverMenu is not { Visible: true } menu || SelectedId != before)
            throw new InvalidOperationException("Right click failed or changed selection");
        menu.Items.Cast<ToolStripItem>().Single(i=>i.Text=="Приоритет").PerformClick();
        menu.Close();
        Application.DoEvents();
        if (priorityPopup is not { Visible: true }) throw new InvalidOperationException("Priority popup");
        priorityPopup.Close();
        Application.DoEvents();
        static IEnumerable<Control> Descendants(Control parent)
        {
            foreach (Control child in parent.Controls)
            {
                yield return child;
                foreach (var nested in Descendants(child)) yield return nested;
            }
        }
        var gear=Descendants(this).OfType<DashboardIcon>().Single(x=>x.AccessibleName=="Настройки");
        gear.PerformClick();
        Application.DoEvents();
        if(settingsPage?.Controls.OfType<Fields>().SingleOrDefault() is not {} settingsFields ||
           settingsPage.Controls.OfType<TableLayoutPanel>().Single().Controls.Count!=5)
            throw new InvalidOperationException("Единые настройки не открылись.");
        CloseSettings();
        foreach (var icon in Descendants(this).OfType<DashboardIcon>().Where(x=>x.AccessibleName!="Настройки").ToArray())
        {
            for (int i = 0; i < 3; i++)
            {
                icon.PerformClick();
                Application.DoEvents();
                if (!toolPanels.TryGetValue(icon, out var panel) || panel.IsDisposed)
                    throw new InvalidOperationException("Панель уничтожена после открытия.");
                panel.Close();
                Application.DoEvents();
                if (panel.IsDisposed) throw new InvalidOperationException("Панель уничтожена после закрытия.");
            }
        }
        foreach (var (label, expected) in new[] { ("Ссылка", "Ссылка"), ("QR-код", "QR-код"), ("Файл", "Файл") })
        {
            busy = true;
            var anchor = toolPanels.Keys.OfType<DashboardIcon>().Single(x =>
                x.AccessibleName == (label is "Клиент" or "VPN" ? "Настройки" : "Добавить"));
            anchor.PerformClick();
            Application.DoEvents();
            var toolsMenu = toolPanels[anchor];
            var item = toolsMenu.Items.Cast<ToolStripItem>().Single(b => b.Text == label);
            if (!toolsMenu.Visible || !toolsMenu.ClientRectangle.Contains(item.Bounds))
                throw new InvalidOperationException($"Menu {label} visible={toolsMenu.Visible} {toolsMenu.ClientRectangle} {item.Bounds}");
            var click = (IntPtr)(((item.Bounds.Top + item.Height / 2) << 16) | (item.Bounds.Left + item.Width / 2));
            SendMessage(toolsMenu.Handle, 0x0200, IntPtr.Zero, click);
            SendMessage(toolsMenu.Handle, 0x0201, (IntPtr)1, click);
            SendMessage(toolsMenu.Handle, 0x0202, IntPtr.Zero, click);
            Application.DoEvents();
            if (toolsMenu.Visible || settingsPage == null || !settingsPage.Controls.OfType<Label>().Any(l => l.Text.Contains(expected)))
                throw new InvalidOperationException($"Команда {label} пропущена при фоновой операции");
            busy = false;
            UpdateControls();
            if (importPage) VerifyImportCommand(label);
            else pageCancel!.PerformClick();
            if (settingsPage != null || !dashboardHero!.Visible) throw new InvalidOperationException("Не восстановлено окно: " + label);
        }
    }

    private void ShowTunSettings() => ShowSettingsPage(true);
    private void ShowRoutingSettings() { ShowSettingsPage(); settingsPage?.Controls.OfType<Fields>().Single().Navigate("Маршрутизация"); }

    private void SetRoutingSettings(DesktopRoutingSettings settings)
    {
        if (!preview) settings.Save();
        if (connection is not null) pendingRouting = SameSettings(routingSettings, settings) ? null : settings;
        else routingSettings = settings;
        UpdateControls();
    }

    private void SetEngineSettings(EngineSettings settings)
    {
        if (!preview) settings.Save();
        if (connection is not null) pendingEngines = SameSettings(engineSettings, settings) ? null : settings;
        else { engineSettings = settings; DesktopConnection.ClearScores(); }
        UpdateControls();
    }

    private void ApplyPendingSettings()
    {
        if (pendingTests is { } tests) { DesktopConnection.Configure(tests); pendingTests = null; ClearTestResults(); }
        if (pendingTunChange) tunSettings = pendingTun;
        if (pendingRouting is not null) routingSettings = pendingRouting;
        if (pendingEngines is not null) { engineSettings = pendingEngines; DesktopConnection.ClearScores(); }
        if (pendingCore is { } core) { corePath = core.Path; coreHash = core.Hash; }
        pendingTunChange = false;
        pendingTun = null;
        pendingRouting = null;
        pendingEngines = null;
        pendingCore = null;
        UpdateModeLabel();
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (settingsPage != null)
        {
            if (keyData == Keys.Escape) { CloseSettings(); return true; }
            if (keyData == (Keys.Control | Keys.S)) { SaveSettings(); return true; }
            return base.ProcessCmdKey(ref msg, keyData);
        }
        if (keyData == (Keys.Alt | Keys.Space)) { ShowWindowMenu(new Point(8, 46)); return true; }
        if (keyData == Keys.F5 && testRunning) { operation?.Cancel(); return true; }
        if (!busy)
        {
            switch (keyData)
            {
                case Keys.F5: Run(TestAsync); return true;
                case Keys.Control | Keys.O: Run(() => { OpenCatalog(); return Task.CompletedTask; }); return true;
                case Keys.Control | Keys.N:
                    Run(async () =>
                    {
                        if (!DiscardChanges()) return;
                        catalog = new();
                        catalogPath = Path.Combine(Path.GetDirectoryName(DefaultCatalogPath)!, "catalog-" + Guid.NewGuid().ToString("N") + ".seeker");
                        catalogLoadBlocked = false;
                        ClearTestResults(); Changed(false);
                    }); return true;
                case Keys.Control | Keys.S: Run(() => { SaveCatalog(false); return Task.CompletedTask; }); return true;
                case Keys.Control | Keys.Shift | Keys.S: Run(() => { SaveCatalog(true); return Task.CompletedTask; }); return true;
                case Keys.Control | Keys.Shift | Keys.O: Run(() => { ChooseCore(); return Task.CompletedTask; }); return true;
                case Keys.Control | Keys.L: Run(() => { AddLink(); return Task.CompletedTask; }); return true;
                case Keys.Control | Keys.U: Run(AddSourceAsync); return true;
                case Keys.Control | Keys.R: Run(RefreshAsync); return true;
                case Keys.Control | Keys.Shift | Keys.U: autoSubscriptions.Checked = !autoSubscriptions.Checked; return true;
                case Keys.Control | Keys.T: Run(() => { ShowTunSettings(); return Task.CompletedTask; }); return true;
                case Keys.Control | Keys.D: Run(() => { ShowRoutingSettings(); return Task.CompletedTask; }); return true;
                case Keys.Delete when profiles.Focused:
                    Run(() => { RemoveProfile(); return Task.CompletedTask; }); Render(); return true;
            }
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    private bool DiscardChanges() => !dirty || MessageBox.Show(this, "Есть несохранённые изменения. Продолжить без сохранения?",
        "Seeker", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes;

    private void OpenCatalog()
    {
        if (!DiscardChanges()) return;
        using var dialog = new OpenFileDialog { Filter = "Каталоги Seeker|*.bin;*.seeker|Все файлы|*.*" };
        if (dialog.ShowDialog(this) == DialogResult.OK) LoadCatalog(dialog.FileName);
    }

    private void LoadCatalog(string path)
    {
        var loaded = store.Load(path);
        catalog = loaded;
        RestoreServerTunings();
        connection?.UpdateCatalog(catalog);
        ClearTestResults();
        catalogPath = Path.GetFullPath(path);
        catalogLoadBlocked = false;
        WritePreference("CatalogPath", catalogPath);
        nextSubscriptionRefresh = DateTimeOffset.UtcNow;
        Changed(false);
    }

    private readonly HashSet<string> replacing = new();
    private bool preservingBatch;
    // Keep the last completed result visible until a replacement is committed.
    private void PrepareRows(IEnumerable<string> ids)
    {
        foreach (var id in ids)
        {
            runningSteps.Remove(id);
            liveLatencies.Remove(id);
            liveMeasurements.Remove(id);
        }
        Render();
    }
    private void ResetRows(IEnumerable<string> ids)
    {
        DesktopConnection.ClearScores();
        foreach(var id in ids)
        {
            runningSteps.Remove(id);
            replacing.Add(id);
            rowTests.Remove(id);
            liveLatencies.Remove(id);
            liveMeasurements.Remove(id);
            testScores.Remove(id);
        }
        Render();
    }

    private void ClearTestResults()
    {
        replacing.Clear();
        rowTests.Clear();
        rowOverrides.Clear();
        testReport = null;
        resultReports = new Dictionary<EngineKind, ScanReport>();
        liveSpeedLabel.Text = "Скорость: —";
        liveBaseline = null;
        baselineLabel.Text = "Исходная сеть: ещё не измерена";
        testScores.Clear();
        liveLatencies.Clear();
        runningSteps.Clear();
        liveMeasurements.Clear();
        testedAt = null;
    }

    private void ShowBaseline(DirectNetworkBaseline? baseline)
    {
        displayedDirectBaseline = baseline;
        RefreshDirectMetrics();
        static string Number(double? value) => value is double n ? n.ToString("0.0") : "—";
        baselineLabel.Text = baseline is null ? "Исходная сеть: нет замера" :
            $"Без HTTP-прокси · HTTPS {Number(baseline.ComparableLatencyMs)} мс · IP { (baseline.IpStable is bool stable ? stable ? "совпадает" : "различается" : "—") } · UDP { (baseline.UdpReachable is bool udp ? udp ? "да" : "нет" : "—") }\n" +
            $"Скорость: ↓ {Number(baseline.DownloadMbps)} / ↑ {Number(baseline.UploadMbps)} Мбит/с · {baseline.MeasuredAt.ToLocalTime():HH:mm}";
    }

    private void RefreshDirectMetrics()
    {
        if (directMetricsLabel is not { } label) return;
        static string Number(double? value, string format) =>
            value is double n && double.IsFinite(n) ? n.ToString(format, System.Globalization.CultureInfo.InvariantCulture) : "—";
        var b = displayedDirectBaseline;
        var site=b?.LiveSite ?? b?.DownloadSite;
        string Metric(double? value,ProbeStep phase,string format)
        {
            if(b==null)return "—";
            if(b.Running==phase)return "…";
            if(value.HasValue)return Number(value,format);
            return b.Running==ProbeStep.None || (int)b.Running>(int)phase ? "?" : "—";
        }
        var ping=Metric(b?.ComparableLatencyMs,ProbeStep.Ping,"0");
        var down=Metric(b?.DownloadMbps,ProbeStep.Download,"0.#");
        var up=Metric(b?.UploadMbps,ProbeStep.Upload,"0.#");
        string prefix=site switch { SpeedSite.Cloudflare=>"CF ",SpeedSite.Moscow=>"MW ",SpeedSite.TenGCom=>"10G ",SpeedSite.Ipeye=>"IPEYE ",SpeedSite.CheckRunet=>"ЧР ",SpeedSite.Clouvider=>"AMS ",_=>"" };
        if(b is {LiveSite:null} && b.UploadSite!=b.DownloadSite)prefix="";
        if (b?.Interfaces.Any(i => i.EndsWith("via throne-tun", StringComparison.Ordinal)) == true)
            prefix = "TUN " + prefix;
        string metrics = $"{ping}мс, {prefix}{down}/{up}";
        if (TextRenderer.MeasureText(metrics + " Мбит/с", label.Font).Width <= label.Width) metrics += " Мбит/с";
        else if (TextRenderer.MeasureText(metrics, label.Font).Width > label.Width) metrics = $"{ping}мс, {prefix}{Metric(b?.DownloadMbps,ProbeStep.Download,"0")}/{Metric(b?.UploadMbps,ProbeStep.Upload,"0")}";
        label.Text = metrics;
        var lines = new List<string> { "Прямое соединение · HTTPS" };
        if (b != null)
        {
            foreach(var endpoint in TestRegions.Direct)
                lines.Add($"{TestRegions.Label(endpoint)} — "+(b.Latencies.TryGetValue(TestRegions.Ping(endpoint),out var ms)?$"{ms:0} мс":"—"));
            lines.Add($"Пинг по площадкам ({b.Latencies.Count}) — {Number(b.ComparableLatencyMs, "0")} мс");
            if(b.DownloadSite is {} ds && b.UploadSite is {} us)lines.Add($"Эталон ↓ {TestRegions.Label(ds)} / ↑ {TestRegions.Label(us)}");
            foreach (var sample in b.Sites)
            {
                string name = TestRegions.Label(sample.Site);
                lines.Add($"{name} ↓ {Number(sample.Download?.Mbps, "0.#")} / ↑ {Number(sample.Upload?.Mbps, "0.#")} Мбит/с");
            }
            string Flag(bool? value)=>b.Running==ProbeStep.Ping ? "—" : b.Running==ProbeStep.Ip ? "…" :
                value==true ? "Да" : value==false ? "Нет" : "?";
            lines.Add($"Стабильный IP — {Flag(b.IpStable)}, UDP — {Flag(b.UdpReachable)}");
            if(b.LiveSpeed is {LiveMbps:double rate} transfer)
                lines.Add($"{(transfer.Upload?"Отдача":"Загрузка")} — {rate:0.#} Мбит/с");
            if(b.IpIssue!=null) lines.Add("IP — "+b.IpIssue);
            else if(b.Running==ProbeStep.None && b.IpStable==null) lines.Add("IP — недостаточно сопоставимых ответов");
            if(b.Running==ProbeStep.None && b.UdpReachable==null) lines.Add("UDP — не удалось получить DNS-ответ");
            if(b.DownloadError!=null) lines.Add("Загрузка — "+b.DownloadError);
            if(b.UploadError!=null) lines.Add("Отдача — "+b.UploadError);
            if (b.Running==ProbeStep.None && !b.CanReuse) lines.Add("Прямой замер неполный");
            lines.AddRange(b.Interfaces);
        }
        tips.SetToolTip(label, string.Join("\n", lines));
    }

    private void SaveCatalog(bool saveAs)
    {
        string? path = catalogPath;
        if (saveAs || path is null)
        {
            using var dialog = new SaveFileDialog { Filter = "Каталог Seeker|*.seeker|Двоичный файл|*.bin",
                DefaultExt = "seeker", AddExtension = true, FileName = path is null ? "catalog.seeker" : Path.GetFileName(path) };
            if (dialog.ShowDialog(this) != DialogResult.OK) return;
            path = dialog.FileName;
        }
        store.Save(path, catalog);
        catalogPath = Path.GetFullPath(path);
        WritePreference("CatalogPath", catalogPath);
        dirty = false;
        StatusText = "Каталог сохранён с защитой Windows.";
    }

    private void ChooseCore()
    {
        using var dialog = new OpenFileDialog { Filter = "Xray|xray.exe|Исполняемые файлы|*.exe", CheckFileExists = true };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        string hash = CoreIntegrity.Hash(dialog.FileName);
        if (MessageBox.Show(this, "Доверять выбранному исполняемому файлу Xray в этом сеансе?",
            "Проверка ядра", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        string path = Path.GetFullPath(dialog.FileName);
        if (connection is not null)
            pendingCore = path == corePath && hash == coreHash ? null : (path, hash);
        else { corePath = path; coreHash = hash; }
        UpdateControls();
        StatusText = "Ядро выбрано. При запуске будет проверен его хеш.";
    }

    private static bool LoadAutoSubscriptions()
    {
        try { return (int)(Seeker.Core.PortableRegistry.GetValue(@"HKEY_CURRENT_USER\Software\Seeker", "AutoSubscriptions", 1) ?? 1) != 0; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidCastException) { return true; }
    }

    private IReadOnlyDictionary<EngineKind, EngineDefinition> Definitions() =>
        EngineSettings.Definitions(corePath, coreHash);

    private void AddLink()
    {
        using var dialog = new TextPrompt("Добавить профиль", "Вставьте ссылку VLESS, VMess, Trojan или Shadowsocks", true);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        var copy = CatalogEditor.Copy(catalog);
        CatalogEditor.AddLink(copy, dialog.Value);
        catalog = copy;
        Changed();
    }

    private static SubscriptionRefreshService RefreshService(HttpClient http) => new(new SubscriptionDownloader(http));
    private async Task AddSourceAsync()
    {
        using var dialog = new TextPrompt("Добавить подписку", "Вставьте HTTPS-адрес подписки", true);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        if (!Uri.TryCreate(dialog.Value, UriKind.Absolute, out var url) || url.Scheme != "https" || url.UserInfo.Length != 0)
            throw new ArgumentException();
        StatusText = "Загрузка подписки…";
        using var http = SubscriptionDownloader.CreateClient();
        catalog = await CatalogEditor.AddSourceAsync(catalog, url, RefreshService(http), operation!.Token);
        Changed();
    }

    private Task RemoveSourceAsync()
    {
        if (sources.SelectedItem is not SourceItem source) return Task.CompletedTask;
        if (MessageBox.Show(this, "Удалить подписку и её сохранённые профили? Для старого каталога может потребоваться обновление остальных подписок.", "Seeker",
            MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return Task.CompletedTask;
        catalog = CatalogEditor.RemoveSource(catalog, source.Id);
        Changed();
        return Task.CompletedTask;
    }

    private Task RefreshAsync() => RefreshSubscriptionsAsync(false);

    private async Task RefreshSubscriptionsAsync(bool automatic)
    {
        var copy = CatalogEditor.Copy(catalog);
        StatusText = "Обновление подписок…";
        using var http = SubscriptionDownloader.CreateClient();
        try
        {
            var service = RefreshService(http);
            var result = automatic ? await service.RefreshAvailableAsync(copy, operation!.Token)
                : await service.RefreshAsync(copy, operation!.Token);
            catalog = copy;
            RestoreServerTunings();
            connection?.UpdateCatalog(copy);
            Changed();
            nextSubscriptionRefresh = DateTimeOffset.UtcNow.AddMinutes(result.FailedSources > 0 ? 5 : preferences.Refresh);
            StatusText = $"Обновлено профилей {result.Servers}. Ошибок подписок {result.FailedSources}.";
        }
        catch (Exception ex) when (automatic && (ex is IOException or HttpRequestException or UnauthorizedAccessException))
        {
            nextSubscriptionRefresh = DateTimeOffset.UtcNow.AddMinutes(5);
            StatusText = "Автообновление не удалось. Повтор через 5 минут.";
        }
    }

    private void RemoveProfile(string? target = null)
    {
        if ((target ?? SelectedId) is not { } id || !catalog.Servers.Any(s => s.Id == id)) return;
        if (MessageBox.Show(this, "Удалить профиль и исключить его из будущих обновлений?",
            "Seeker", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        CatalogEditor.RemoveProfile(catalog, id);
        rowTests.Remove(id);
        Changed();
    }

    private void ToggleProfile()
    {
        if (SelectedId is not { } id) return;
        var p = catalog.GetPreferences(id);
        catalog.SetPreferences(id, p with { Enabled = !p.Enabled });
        Changed();
    }

    private void SetPriority()
    {
        if (SelectedId is not { } id) return;
        var p = catalog.GetPreferences(id);
        using var dialog = new TextPrompt("Приоритет", "От 0 до 10. Каждый уровень добавляет 5 баллов. С 3 профиль отбраковывается только при недоступности.", false, p.Priority.ToString());
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        if (!int.TryParse(dialog.Value, out int value) || value is < 0 or > ServerPriority.Maximum) throw new ArgumentException();
        if(value>=ServerPriority.QualityExemption)DeepRejections.Shared.Reset(ConnectionOptimizer.Network,id,true);
        catalog.SetPreferences(id, p with { Priority = value });
        DesktopConnection.ClearScores();
        connection?.UpdateCatalog(catalog);
        if (testReport is not null)
            testScores = new(new ServerSelectionPolicy { Adaptive=true, SoftQuality = true }.Select(testReport.Measurements,
                null, DateTimeOffset.UtcNow, null, priorities: Priorities(), baseline: testReport.Baseline).Scores);
        Changed();
    }

    private async Task ConnectAsync(string? resumeId=null,bool handoff=false)
    {
        recoverAt=null;
        if ((resumeId ?? SelectedId) is not { } id || !catalog.GetPreferences(id).Enabled) return;
        var definitions = Definitions();
        if(definitions.Count==0 || !handoff && !await BeforeVpnAsync())return;
        var selectedKind = ManualEngineFor(id);
        if (!definitions.TryGetValue(selectedKind, out var engine))
        { StatusText = "Выбранный движок отсутствует."; return; }
        if (tunSettings == null && routingSettings?.Policy?.Geo == true && engine.Kind != EngineKind.Xray)
        { MessageBox.Show(this, "Для GeoIP и GeoSite выберите Xray или включите TUN.", "Seeker"); return; }
        var server = catalog.Servers.Single(s => s.Id == id);
        if (!handoff && !ConfirmTun(id)) return;
        StatusText = "Подключение и проверка…";
        if (routingSettings is null) { StatusText = "Правила не прочитаны. Откройте «VPN»."; return; }
        var session = routingSettings.CreateConnection(tunSettings?.DnsAddress, tunSettings?.AllowProxyTcpFallback ?? false);
        connecting = true;
        powerButton.BeginProgress(false);
        double started = ScanRingProgress.Now;
        powerButton.FollowProgress(() =>
        {
            double elapsed = ScanRingProgress.Now - started;
            return (float)(elapsed / (elapsed + 4500));
        });
        UpdateControls();
        try
        {
            var token=operation!.Token;
            var scope=ConnectionOptimizer.Network;
            var tuned=ServerTuning.Get(id);
            async Task Start(ImportedServer target, EngineDefinition definition) =>
                await session.StartSelectedAsync(target,definition.Executable,definition.Sha256,Path.GetDirectoryName(definition.Executable)!,
                    token,definition,tunSettings?.OutboundInterface,ProfileDefinitions());
            try
            {
                await Start(server,engine);
                if(tuned?.Engine==engine.Kind)TuningHistory.Observe(scope,id,true,false);
            }
            catch(Exception e) when(!token.IsCancellationRequested && tuned?.Engine==engine.Kind &&
                e is IOException or HttpRequestException or TimeoutException)
            {
                var original=server.OriginalEndpoint();
                await Start(original,DesktopConnection.Resolve(original,ProfileDefinitions()));
                TuningHistory.Observe(scope,id,false,true);
                DesktopConnection.ClearScores();
            }
            if(handoff)
            {
                token.ThrowIfCancellationRequested();
                if(systemTun==null || tunSwitch==null || session.Port==null)throw new IOException("TUN недоступен.");
                var pending=connection!=tunOwner?connection:null;
                AdoptTransport(session);
                if(pending!=null)releasing.Add(pending.DisposeAsync().AsTask());
                automaticTesting=false;
                automaticCancelRequested=false;
                EndSteps();
            }
            else if (tunSettings is null) await ActivateSystemProxyAsync(session);
            else await ActivateTunAsync(session, operation!.Token);
            connection = session;
            WritePreference("ConnectionIntent","1");
            failedProfile=null;
            powerButton.FinishProgress(true);
            UpdateConnectionStatus();
        }
        catch(Exception ex)
        {
            if(handoff)powerButton.FinishProgress(true);else powerButton.ClearProgress();
            await session.DisposeAsync();
            if(operation?.IsCancellationRequested==true)throw;
            if(ex is SystemTunException tunnel){Notice(tunnel.Message);return;}
            if(ex is not (IOException or TimeoutException or HttpRequestException or OperationCanceledException or System.Net.Sockets.SocketException))throw;
            failedProfile=id;
            Notice($"Не удалось подключиться к {server.Name}."+(handoff?" Прежнее соединение сохранено.":""));
        }
        finally { connecting = false; UpdateControls(); }
    }

    private static (string,Dictionary<string,string>) RecoveryFiles()
    {
        string helper = Path.Combine(PortableRegistry.Root, "app", "recovery");
        var hashes = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string,string>>(
            File.ReadAllText(Path.Combine(PortableRegistry.Root, "app", "recovery-hashes.json")))
            ?? throw new IOException("Recovery hashes unavailable.");
        return (helper,hashes);
    }

    private bool ConfirmTun(string? requested=null)
    {
        if (tunSettings is null) return true;
        if (!SystemTunSession.IsAdministrator())
        {
            try
            {
                // ShellExecute elevation does not reliably inherit DOTNET_ROOT.
                // Elevate the .NET Framework launcher, which sets it for the child.
                string launcher = Environment.ProcessPath ?? throw new IOException("Executable unavailable.");
                var info = new System.Diagnostics.ProcessStartInfo(launcher)
                { UseShellExecute = true, Verb = "runas" };
                if(!autoMode && (requested??SelectedId) is {} selected) WritePreference("SelectedServer",selected);
                info.ArgumentList.Add("--handoff");
                info.ArgumentList.Add(Environment.ProcessId.ToString());
                foreach (var arg in Environment.GetCommandLineArgs().Skip(1)) info.ArgumentList.Add(arg);
                if (System.Diagnostics.Process.Start(info) is not null) Post(() => { exitTray = true; Close(); });
            }
            catch (System.ComponentModel.Win32Exception) { Notice("Запрос UAC отменён или не выполнен."); }
            return false;
        }
        var original = new WindowsProxyStore().Read();
        if ((original.Flags & (2u | 4u)) != 0)
        {
            Notice("Перед TUN отключите другой системный прокси Windows.");
            return false;
        }
        return true;
    }

    private bool updatingLists,repeatLists;
    private async void ApplyLiveLists(bool dynamicOnly=false)
    {
        if(updatingLists){repeatLists|=!dynamicOnly;return;}
        if(systemTun is not { CanUpdateRoutes:true } tunnel ||
            connection is not {} session || tunSettings is not {} current || routingSettings is not {} route ||
            pendingTunChange && pendingTun==null)return;
        var target=dynamicOnly?current:pendingTun??current;
        var desired=dynamicOnly?route:pendingRouting??route;
        var next=current with { DirectApplications=target.DirectApplications,VpnApplications=target.VpnApplications,
            ProcessParents=target.ProcessParents,IndependentApps=target.IndependentApps,AppOwners=target.AppOwners };
        var updated=route with { Json=desired.Json,SharedSites=desired.SharedSites,Split=desired.Split };
        if(!dynamicOnly && SameSettings(next,current) && SameSettings(updated,route))return;
        updatingLists=true;
        try
        {
            var links=RoutingRuleEditor.Parse(updated.Json);
            var rules=links.CreateRules();
            if(updated.UsesRules)rules.SetOverride(current.DnsAddress,true);
            var direct=dynamicOnly?session.DirectHosts:rules.DirectHosts;
            var hosts=dynamicOnly?session.ProxyHosts?.ToArray():updated.UsesRules?rules.GetProxyHosts(DateTimeOffset.UtcNow).ToArray():null;
            var bypass=next.DirectApplications.Concat(Definitions().Values.Select(d=>Path.GetFullPath(d.Executable)))
                .Append(Environment.ProcessPath!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            bool ok=await Task.Run(()=>tunnel.UpdateRoutes(bypass,next.VpnApplications??[],direct,hosts,links));
            if(systemTun!=tunnel || connection!=session)return;
            if(!ok){ StatusText="Xray не применил списки. Настройки сохранены.";return; }
            tunDirectHosts=direct;tunProxyHosts=hosts;
            if(!dynamicOnly)
            {
                session.UpdateTunRules(updated.UsesRules?rules:null);
                tunSettings=next;routingSettings=updated;
                if(SameSettings(next,pendingTun)) { pendingTun=null;pendingTunChange=false; }
                if(SameSettings(updated,pendingRouting))pendingRouting=null;
                StatusText="Списки применены без переподключения.";
                UpdateControls();
            }
        }
        catch(Exception) { if(systemTun==tunnel)StatusText="Не удалось обновить маршруты TUN."; }
        finally
        {
            updatingLists=false;
            if(repeatLists && systemTun==tunnel)
            {
                repeatLists=false;
                ApplyLiveLists();
            }
        }
    }

    private async Task ActivateTunAsync(DesktopConnection session, CancellationToken token)
    {
        if (tunSettings is null ||
            catalog.Servers.FirstOrDefault(s => s.Id == session.CurrentServerId) is not { } server)
            throw new IOException("TUN prerequisites unavailable.");
        var (helper,hashes)=RecoveryFiles();
        var engine = session.CurrentEngine ?? throw new IOException("Active engine unavailable.");
        var definitions = Definitions();
        if (!definitions.TryGetValue(engine,out var definition)) throw new SystemTunException("Выбранный движок недоступен.");
        var apps = tunSettings.DirectApplications
            .Concat(definitions.Values.Select(d => Path.GetFullPath(d.Executable))).Append(Environment.ProcessPath!)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var hosts = session.ProxyHosts?.ToArray();
        tunDirectHosts=session.DirectHosts;
        var frontend=definitions.GetValueOrDefault(EngineKind.Xray)??definition;
        if(session.Port is not int port)throw new SystemTunException("Локальный прокси недоступен.");
        var gateway=new TunSwitch(port,session.Traffic);
        try
        {
            systemTun = await SystemTunSession.StartAsync(true, tunSettings with { Stack="mixed", DirectApplications = apps, DirectHosts=tunDirectHosts, SiteLinks=routingSettings==null?null:RoutingRuleEditor.Parse(routingSettings.Json), Policy = routingSettings?.Policy },
            definition, server, hosts, helper, hashes, token,
            frontend,gateway.Port,Book(tunSettings.OutboundAdapterId));
        }
        catch { await gateway.DisposeAsync();throw; }
        systemTun.RecentProxyReplies=()=>gateway.Traffic.HasReplies;
        tunSwitch=gateway;
        tunOwner=session;
        tunPort=port;
        tunEndpoint=session.CurrentEndpoint;
        tunServerId = session.CurrentServerId;
        tunProxyHosts = hosts;
        StatusText = "Системный TUN подключён.";
    }

    private async Task ActivateSystemProxyAsync(DesktopConnection session)
    {
        if (session.HttpPort is not int port) throw new IOException("HTTP proxy is unavailable.");
        var original = new WindowsProxyStore().Read();
        if ((original.Flags & (2u | 4u)) != 0 &&
            MessageBox.Show(this, "В Windows уже задан прокси или сценарий настройки. Временно заменить его на Seeker? После отключения прежние настройки будут восстановлены.",
                "Прокси Windows", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            throw new OperationCanceledException();
        systemProxy = await WindowsProxySession.StartAsync(port, original);
    }

    private static string SelectionReason(string reason) => reason switch
    {
        "SiteCoverage" => "Выбран сервер с доступом ко всем проверенным площадкам.",
        "HealthCheckFailover" => "Предыдущий сервер не ответил при подключении. Выбран следующий по баллам.",
        "InitialSelection" => "Первоначальный выбор по итоговому баллу.",
        "Improvement" => "Преимущество не менее 5 баллов.",
        "CurrentBest" => "Текущий профиль лучший.",
        "Cooldown" => "Пауза между переключениями.",
        "InsufficientImprovement" => "Преимущество меньше 5 баллов.",
        "CurrentUnmeasured" => "Текущий профиль измерен не полностью.",
        "CurrentNotEligible" or "CurrentLatencyRejected" or "CurrentFailed" or "CurrentUdpFailed" =>
            "Текущий профиль не прошёл проверку.",
        "ConfirmedDegradation" => "Подтверждено ухудшение.",
        _ => "Причина — " + reason
    };

    private async Task AutoAsync(bool handoff=false,string? restoreServer=null)
    {
        recoverAt=null;
        if (routingSettings is null) { StatusText = "Правила не прочитаны. Откройте «VPN»."; return; }
        var definitions = Definitions();
        var order = OptimizationOrder(definitions);
        definitions=definitions.Where(p=>order.Contains(p.Key)).ToDictionary();
        if (order.Length == 0) { StatusText = "Для выбранного режима нет включённых движков."; return; }
        if(!handoff && (!await BeforeVpnAsync() || !ConfirmTun()))return;
        var session = routingSettings.CreateConnection(tunSettings?.DnsAddress, tunSettings?.AllowProxyTcpFallback ?? false);
        var initial = definitions[order[0]];
        session.StartAutomatic(CatalogEditor.Copy(catalog), initial.Executable, initial.Sha256, Path.GetDirectoryName(initial.Executable)!,
            cycle => Post(() =>
            {
                if (connection != session) return;
                if(systemTun!=null)AdoptTransport(session);
                bool early=cycle.Decision.Reason=="EarlySelection";
                automaticCancelRequested = false;
                if (!early && automaticTesting && !testRunning)
                    powerButton.FinishProgress(systemTun is not null || systemProxy is not null);
                if(!early){automaticTesting = false; if(!testRunning) EndSteps();}
                if (tunSettings is not null && systemTun is null && !tunStarting && session.Port is not null && !busy)
                {
                    tunStarting = true;
                    Run(async () =>
                    {
                        try { await ActivateTunAsync(session, operation!.Token); }
                        catch { await LostConnection(); throw; }
                        finally { tunStarting = false; }
                    });
                }
                if(early)
                {
                    Notice("AUTO подключил "+catalog.Servers.FirstOrDefault(s=>s.Id==cycle.ActiveServerId)?.Name+". Проверка остальных продолжается.");
                    UpdateControls();
                    return;
                }
                if(cycle.Report==null && cycle.Measurements.Count==0)
                {
                    Render();
                    Notice(cycle.Decision.Reason=="StartupRecovery"?"AUTO восстановил подключение к "+catalog.Servers.FirstOrDefault(x=>x.Id==cycle.ActiveServerId)?.Name:cycle.ActiveServerId==null?"AUTO не нашёл доступный сервер.":"AUTO переключился на резервный сервер.");
                    return;
                }
                foreach(var id in cycle.Measurements.Select(m=>m.ServerId))
                {
                    rowTests.Remove(id);
                    rowOverrides.Remove(id);
                    replacing.Remove(id);
                }
                testReport = cycle.Report ?? new(cycle.Measurements, cycle.Latencies is null
                    ? new Dictionary<string, LatencySample>() : new Dictionary<string, LatencySample>(cycle.Latencies), cycle.Baseline);
                resultReports = testReport.EngineReports is { Count: > 0 } reports ? reports :
                    new Dictionary<EngineKind, ScanReport> { [cycle.ReportEngine] = testReport };
                ShowBaseline(cycle.Baseline);
                testScores = new(cycle.Decision.Scores);
                testedAt = cycle.TestedAt ?? DateTimeOffset.UtcNow;
                SaveHistory(testReport,testedAt.Value,testScores);
                Render();
                var server = catalog.Servers.FirstOrDefault(s => s.Id == cycle.ActiveServerId);
                var target = catalog.Servers.FirstOrDefault(s => s.Id == cycle.Decision.ServerId);
                selectionLabel.Text = "Решение автовыбора — " + (target?.Name ?? "нет кандидата") +
                    ". " + SelectionReason(cycle.Decision.Reason);
                StatusText = cycle.Decision.ServerId is null && server is not null
                    ? "Подходящих серверов нет. Текущее соединение сохранено до следующей проверки."
                    : cycle.Decision.ServerId != cycle.ActiveServerId && server is not null
                    ? "Не удалось переключиться на выбранный профиль. Текущее соединение сохранено."
                    : server is null ? "Подходящий сервер не найден. Автовыбор продолжится." :
                    "Активный профиль " + server.Name;
                if(server!=null)failedProfile=null;
                Notice(server==null?"AUTO не нашёл доступный сервер.":$"AUTO · {server.Name} · "+(cycle.FromScoreCache?"свежий тест":"по результатам проверки"));
                if (ServerScanner.UsesPrimarySpeedOnly(cycle.Measurements) || cycle.Baseline is { SecondaryExpected: true, SecondaryComplete: false })
                    StatusText += ". Скорость сравнивается по Cloudflare";
            }),
            error => Post(() =>
            {
                if (connection == session)
                {
                    automaticTesting = false; if(!testRunning) EndSteps();
                    automaticCancelRequested = false;
                    if (!testRunning)
                    {
                        if (systemTun is not null || systemProxy is not null) powerButton.FinishProgress(true);
                        else powerButton.ClearProgress();
                    }
                    UpdateControls();
                    Render();
                    Notice(error == typeof(ScanCanceledException)
                        ? "Проверка отменена. Автовыбор продолжится по расписанию."
                        : "Ошибка проверки. Автовыбор повторит попытку.");
                }
            }),
            p => Post(() =>
            {
                if (connection != session || testRunning || automaticCancelRequested) return;
                if (!automaticTesting)
                {
                    StartScanAnimation(powerButton, automaticRingProgress, 1, true,
                        catalog.Servers.Count(s => catalog.GetPreferences(s.Id).Enabled));
                }
                automaticTesting = true;
                automaticRingProgress.Report(p);
            if(p.Phase is "baseline" or "latency")testCaption=p.Phase=="baseline"?"Direct\nПинг":$"Пинг серверов\n{p.Completed} / {p.Total}";
                UpdateControls();

                string phase = p.Phase switch { "retry" => "Все серверы отбракованы. Повтор", "baseline" => "Исходная сеть", "latency" => "Задержка", "speed" => "Скорость", _ => "Полный тест" };
                StatusText = $"Автовыбор. {phase} {p.Completed}/{p.Total}" +
                    (p.Deferred > 0 ? $". Отложено {p.Deferred}" : "");
            }),
            u => Post(() =>
            {
                if (connection == session && !testRunning) ApplyScanUpdate(u);
            }), definitions, order, tunSettings?.OutboundInterface,restoreServer);
        connection = session;
        StatusText = "Проверка серверов. Можно отключить её кнопкой ниже.";
        return;
    }

    private static string DirectReport(DirectNetworkBaseline b) =>
        System.Text.Json.JsonSerializer.Serialize(new
        {
            b.MeasuredAt, b.Interfaces,
            latencySites=b.Latencies.Count,
            pingSite="median-fastest-three",
            pingMs=TestRegions.Direct.ToDictionary(x=>x.ToString(),x=>b.Latencies.TryGetValue(TestRegions.Ping(x),out var ms)?(double?)ms:null),
            b.ComparableLatencyMs, b.HttpsSuccesses, b.HttpsAttempts,
            sites = b.Sites.Select(x => new { Site = x.Site.ToString(), x.Download, x.Upload, x.DownloadError, x.UploadError }),
            speedSite=b.DownloadSite?.ToString(), uploadSite=b.UploadSite?.ToString(),
            minimumDownload=b.DownloadMbps*ProfileQuality.MinimumDownloadRatio, minimumUpload=b.UploadMbps*ProfileQuality.MinimumUploadRatio,
            seconds = DesktopConnection.Tests.Seconds, streams = DesktopConnection.Tests.Streams,
            b.DownloadResult, b.DownloadError, b.UploadResult, b.UploadError
        }, new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

    internal static void RecordSpeedObservation(string id,SpeedSite site,bool upload,double rate,double? threshold,string decision)
    {
        try
        {
            var directory=Directory.CreateDirectory(Path.GetDirectoryName(DefaultCatalogPath)!);
            var path=Path.Combine(directory.FullName,"speed-checks.jsonl");
            var key=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(id)))[..12];
            var line=System.Text.Json.JsonSerializer.Serialize(new { time=DateTimeOffset.UtcNow,server=key,site=site.ToString(),
                direction=upload?"upload":"download",mbps=rate,threshold,below=rate<threshold,decision });
            lock(ReportLock)
            {
                if(File.Exists(path) && new FileInfo(path).Length>2097152)File.Move(path,path+".prev",true);
                File.AppendAllText(path,line+Environment.NewLine);
            }
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException) { System.Diagnostics.Trace.WriteLine(ex.GetType().Name); }
    }

    private static readonly object ReportLock = new();
    internal static void RecordDirectTest(DirectNetworkBaseline b)
    {
        try
        {
            var directory = Directory.CreateDirectory(Path.GetDirectoryName(DefaultCatalogPath)!);
            var path = Path.Combine(directory.FullName, "last-direct-test.json");
            var staging = path + "." + Environment.ProcessId + ".tmp";
            lock (ReportLock)
            {
                try { File.WriteAllText(staging, DirectReport(b)); File.Move(staging, path, true); }
                finally { if (File.Exists(staging)) File.Delete(staging); }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Trace.WriteLine("Direct report: " + ex.GetType().Name);
        }
    }

    private void ApplyScanUpdate(ScanUpdate u)
    {
        if(u.Reset)
        {
            liveLatencies.Remove(u.ServerId);
            liveMeasurements.Remove(u.ServerId);
            runningSteps.Remove(u.ServerId);
            testScores.Remove(u.ServerId);
        }
        if (u.Baseline is not null)
        {
            liveBaseline = u.Baseline.WithTariff(DesktopConnection.Tests.DownloadTariff,DesktopConnection.Tests.UploadTariff);
            if (u.Baseline.LiveSpeed is { } directSpeed) ShowLiveSpeed("Прямое соединение", directSpeed);
            if (u.Baseline.DownloadMbps.HasValue || u.Baseline.UploadMbps.HasValue)
                StatusText = $"Прямое соединение: загрузка {u.Baseline.DownloadMbps:0.0}, отдача {u.Baseline.UploadMbps:0.0} Мбит/с";
            ShowBaseline(u.Baseline);
            return;
        }
        var step=u.Measurement?.Running ?? u.Step;
        if(step!=ProbeStep.None)
        {
            var label=step switch {ProbeStep.Ping=>"Пинг",ProbeStep.Download=>"Входящая",ProbeStep.Upload=>"Исходящая",_=>"IP + UDP"};
            testCaption=(catalog.Servers.FirstOrDefault(x=>x.Id==u.ServerId)?.Name??"Direct")+"\n"+label;
            UpdateCaptions();
        }
        if(step==ProbeStep.None) runningSteps.Remove(u.ServerId);
        else runningSteps[u.ServerId]=step;
        if (u.Latency is not null) liveLatencies[u.ServerId] = u.Latency;
        if (u.Measurement is not null) liveMeasurements[u.ServerId] = u.Measurement;
        var currentServer = catalog.Servers.FirstOrDefault(s => s.Id == u.ServerId);
        if (currentServer is not null && u.Measurement?.LiveSpeed is { } speed)
        {
            (testRunning ? manualRingProgress : automaticRingProgress).Transfer(speed);
            ShowLiveSpeed(currentServer.Name, speed);
        }
        if (currentServer is not null && u.Latency?.MedianMs is double ms)
            StatusText = $"{currentServer.Name}: отклик {ms:0.0} мс ({u.Latency.Successes}/{u.Latency.Attempts})";
        if (currentServer is not null && u.Measurement is { SpeedMeasured: false } partial &&
            (partial.DownloadMbps.HasValue || partial.UploadMbps.HasValue))
            StatusText = $"{currentServer.Name}: загрузка {partial.DownloadMbps:0.0}, отдача {partial.UploadMbps:0.0} Мбит/с";
        if(testRunning && (rowTests.ContainsKey(u.ServerId) ||
            preservingBatch && (testReport?.Latencies.ContainsKey(u.ServerId)==true ||
                testReport?.Measurements.Any(m=>m.ServerId==u.ServerId)==true))) return;
        if(automaticTesting && !testRunning && (rowTests.ContainsKey(u.ServerId) ||
            testReport?.Latencies.ContainsKey(u.ServerId)==true || history.ContainsKey(u.ServerId)))return;
        var item = profiles.Find(u.ServerId);
        var server = catalog.Servers.FirstOrDefault(s => s.Id == u.ServerId);
        if (item is null || server is null) return;
        liveLatencies.TryGetValue(u.ServerId, out var latency);
        liveMeasurements.TryGetValue(u.ServerId, out var measurement);
        double? score = measurement is { SpeedMeasured: true, RejectionReason: null }
            ? ProfileQuality.Explain(measurement, liveBaseline, true).Total + ServerPriority.Bonus(u.ServerId, Priorities()) : null;

        string? active = systemTun is not null ? tunServerId :
            systemProxy is not null ? connection?.CurrentServerId : null;
        FillDashboardItem(item, server, catalog.GetPreferences(server.Id), latency, measurement, score, active);
        ShowDeep(item,preview?"":ConnectionOptimizer.Network,catalog.GetPreferences(server.Id).Priority);
        profiles.RefreshRow();
    }

    internal static void StartScanAnimation(PowerButton button, ScanRingProgress scan, int passes = 1, bool automatic = false, int servers = 1)
    {
        scan.Reset(passes, automatic: automatic, servers: servers);
        button.BeginProgress(false);
        button.FollowProgress(() => scan.Sample(ScanRingProgress.Now));
    }

    private void StartScanAnimation(ScanRingProgress scan, int passes = 1) =>
        StartScanAnimation(powerButton, scan, passes);

    private Task TestAsync()=>TestBatchAsync(null);
    private async Task TestBatchAsync(HashSet<string>? group,bool forceSpeed=false)
    {
        if(!await PrepareTests())return;
        var available=ProfileDefinitions();
        if (available.Values.FirstOrDefault() is not {} engine)
        { StatusText = "Выбранный движок отсутствует."; return; }
        var network=ConnectionOptimizer.Network;
        bool individual=group?.Count==1 && runningGroup==null;
        var enabled = catalog.Servers.Where(s => (group?.Contains(s.Id) ?? catalog.GetPreferences(s.Id).Enabled) &&
            (individual || DeepRejections.Allowed(network,s.Id,catalog.GetPreferences(s.Id).Priority))).ToArray();
        if(individual && enabled.Length==1 && !DeepRejections.Allowed(network,enabled[0].Id,catalog.GetPreferences(enabled[0].Id).Priority))
            ServerScanner.ForgetResults([enabled[0].Id]);
        if(group!=null)group=enabled.Select(s=>s.Id).ToHashSet();
        if (enabled.Length == 0) return;
        testRunning = true;
        StartScanAnimation(powerButton, manualRingProgress, servers: enabled.Length);
        if (group==null)
        {
            preservingBatch=true;
            PrepareRows(enabled.Select(s=>s.Id));
        }
        else PrepareRows(group);
        Render();
        UpdateControls();
        StatusText = "Проверка задержки…";
        var progress = new Progress<ScanProgress>(p =>
        {
            if (!testRunning) return;
            manualRingProgress.Report(p);
            if(p.Phase is "baseline" or "latency")testCaption=p.Phase=="baseline"?"Direct\nПинг":$"Пинг серверов\n{p.Completed} / {p.Total}";
            string phase = p.Phase switch { "retry" => "Все серверы отбракованы. Повтор", "baseline" => "Исходная сеть", "latency" => "Задержка", "speed" => "Скорость", _ => "Полный тест" };
            StatusText = $"{phase} {p.Completed}/{p.Total}" + (p.Deferred > 0 ? $". Отложено {p.Deferred}" : "");
        });
        var scanOperation=operation;
        var updates = new Progress<ScanUpdate>(u => { if (testRunning && operation==scanOperation) ApplyScanUpdate(u); });
        try
        {
            var priorities = Priorities();
            var report = await DesktopConnection.TestAsync(enabled, connection?.CurrentServerId, engine.Executable, engine.Sha256,
                Path.GetDirectoryName(engine.Executable)!, progress, operation!.Token, updates, engine.Kind, priorities,available,forceSpeed);
            var now = DateTimeOffset.UtcNow;
            if (group!=null)
            {
                var partial=new ServerSelectionPolicy{Adaptive=true,SoftQuality=true}.Select(report.Measurements,null,now,null,
                    priorities:priorities,baseline:report.Baseline);
                DesktopConnection.Scores.UpdateRanking(group,partial.MeasuredScores??partial.Scores,true);
                DesktopConnection.Scores.MergeReport(report,partial.MeasuredScores??partial.Scores,now,engine.Kind,priorities);
                foreach (var id in group)
                {
                    var measurement=report.Measurements.FirstOrDefault(m=>m.ServerId==id);
                    var latencies=new Dictionary<string,LatencySample>();
                    if (report.Latencies.TryGetValue(id,out var latency)) latencies[id]=latency;
                    rowOverrides.Add(id);
                    rowTests[id]=new RowResult { At=now, Full=new ScanReport(measurement==null?[]:[measurement],latencies,report.Baseline),FullAt=now };
                }
                SaveHistory(report,now,partial.Scores);
                ShowBaseline(report.Baseline);
                Render();
                powerButton.FinishProgress(systemTun is not null || systemProxy is not null);
                return;
            }
            var decision = new ServerSelectionPolicy { Adaptive=true, SoftQuality = true }.Select(report.Measurements, null, now, null,
                priorities: priorities, baseline: report.Baseline);
            var scores = decision.Scores;
            DesktopConnection.RememberReport(enabled.Select(s => s.Id), decision.MeasuredScores ?? scores, report, now, engine.Kind,
                enabled.ToDictionary(s => s.Id, s => priorities[s.Id], StringComparer.Ordinal));
            replacing.Clear();
            rowTests.Clear();
            rowOverrides.Clear();
            testReport = report;
            resultReports = new Dictionary<EngineKind, ScanReport> { [engine.Kind] = report };
            ShowBaseline(report.Baseline);
            testScores = new(scores);
            SaveHistory(report,now,scores);
            testedAt = now;
            Render();
            StatusText = $"Проверено {report.Latencies.Count}. Скорость {report.Measurements.Count(m=>m.SpeedMeasured)}. Баллы доступны для полных результатов.";
            if (ServerScanner.UsesPrimarySpeedOnly(report.Measurements) || report.Baseline is { SecondaryExpected: true, SecondaryComplete: false })
                StatusText += " Скорость сравнивается по Cloudflare: вторая площадка ответила не всем.";
            powerButton.FinishProgress(systemTun is not null || systemProxy is not null);
        }
        finally
        {
            EndSteps();
            preservingBatch=false;
            if (testReport is null && group==null) powerButton.ClearProgress();
            if (testReport is null && group==null)
            {
                testReport = new(liveMeasurements.Values.ToArray(), new Dictionary<string, LatencySample>(liveLatencies));
                testedAt = DateTimeOffset.UtcNow;
            }
            testRunning = false;
            Render();
        }
    }

    private DateTime? recoverAt;
    private bool backgroundRetry;
    private string? recoverServer,lastConnected;
    private DesktopConnection? qualitySession;
    private string? qualityServer;
    private double? connectionLatency;
    private DateTimeOffset nextQualityCheck=DateTimeOffset.MinValue;
    private bool checkingQuality;

    private async void CheckConnectionQuality(DesktopConnection session,string id,int port)
    {
        checkingQuality=true;
        try
        {
            double? ms=null;
            using(var client=ProxyObservationCollector.CreateProxyClient(port))
            using(var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5)))
            {
                try
                {
                    var watch=System.Diagnostics.Stopwatch.StartNew();
                    using var response=await client.GetAsync(DesktopConnection.Tests.Target,HttpCompletionOption.ResponseHeadersRead,timeout.Token);
                    if(response.IsSuccessStatusCode)ms=watch.Elapsed.TotalMilliseconds;
                }
                catch(Exception ex) when(ex is HttpRequestException or OperationCanceledException or IOException) {}
            }
            if(connection!=session || session.CurrentServerId!=id || closing)return;
            if(connectionLatency==null && ms!=null){connectionLatency=ms;return;}
            bool lost=ms==null || preferences.DetectLatencyIncrease && connectionLatency is double initial && ms.Value-initial>=preferences.RecoveryDelta;
            if(!lost || busy || (!autoMode && !preferences.Restore))return;
            Run(async ()=>{
                await DisconnectAsync(preserveIntent:true);
                if(autoMode)
                {
                    string? candidate=preferences.FastAutoRecovery?await FindQuickServer(id,operation!.Token):null;
                    await AutoAsync(restoreServer:candidate);
                }
                else await ResumeConnection(id,false,preferences.RecoveryFallback);
            });
        }
        finally {checkingQuality=false;}
    }
    private void ScheduleRecovery(string? server)
    {
        if((!preferences.Restore && !autoMode) || closing || preview || (!autoMode && (server==null ||
            !catalog.Servers.Any(s=>s.Id==server && catalog.GetPreferences(s.Id).Enabled)))) return;
        recoverServer=server;
        recoverAt=DateTime.UtcNow.AddSeconds(15);
        StatusText="Повтор подключения через 15 секунд.";
    }
    private async Task LostConnection()
    {
        var id=connection?.CurrentServerId ?? lastConnected;
        await DisconnectAsync(preserveIntent:true);
        ScheduleRecovery(id);
    }
    private async Task<string?> FindQuickServer(string? exclude,CancellationToken token)
    {
        var definitions=ProfileDefinitions();
        using var limit=new SemaphoreSlim(10);
        var candidates=catalog.Servers.Where(s=>s.Id!=exclude && catalog.GetPreferences(s.Id).Enabled).Select(async s=>{
            await limit.WaitAsync(token);
            try
            {
                var engine=DesktopConnection.Resolve(s,definitions);
                using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);
                budget.CancelAfter(TimeSpan.FromSeconds(6));
                var probe=DesktopConnection.CreateProbe(engine.Executable,engine.Sha256,Path.GetDirectoryName(engine.Executable)!,
                    engine.Kind,tunSettings?.OutboundInterface);
                probe.ResolveProfile=x=>DesktopConnection.Resolve(x,definitions);
                probe.QuickSpeed=true;
                var ping=await probe.LatencyAsync(s,budget.Token);
                return (s.Id,ms:Available(ping)?ping.MedianMs??double.PositiveInfinity:double.PositiveInfinity);
            }
            catch(Exception ex) when(!token.IsCancellationRequested && ex is IOException or HttpRequestException or
                TimeoutException or OperationCanceledException or System.Net.Sockets.SocketException)
            {return (s.Id,ms:double.PositiveInfinity);}
            finally {limit.Release();}
        });
        var results=await Task.WhenAll(candidates);
        return results.Where(r=>double.IsFinite(r.ms)).OrderBy(r=>r.ms).Select(r=>r.Id).FirstOrDefault();
    }

    private async Task ResumeConnection(string? server,bool explicitHandoff=false,bool quickFallback=false)
    {
        if(closing || connection!=null)return;
        operation!.Token.ThrowIfCancellationRequested();
        if(autoMode)
        {
            try { await AutoAsync(restoreServer:server); }
            finally
            {
                if(connection==null && operation?.IsCancellationRequested==false && !explicitHandoff)
                    ScheduleRecovery(server);
            }
            return;
        }
        if(server==null || !catalog.Servers.Any(s=>s.Id==server && catalog.GetPreferences(s.Id).Enabled))
        {
            if(!quickFallback)return;
            server=await FindQuickServer(null,operation!.Token);
            if(server==null)return;
        }
        // An elevated relaunch continues an explicit connect. Its normal health check
        // already verifies the proxy, so do not impose the startup probe deadline.
        if(explicitHandoff){await ConnectAsync(server);return;}
        if(!DeepRejections.Allowed(ConnectionOptimizer.Network,server,catalog.GetPreferences(server).Priority))
        {
            if(!quickFallback)return;
            server=await FindQuickServer(server,operation!.Token);
            if(server==null)return;
        }
        restoring=true;
        var token=operation!.Token;
        UpdateControls();
        try
        {
            // The normal connection path checks the actual transport.
            await ConnectAsync(server);
            if(connection==null && quickFallback && !token.IsCancellationRequested)
            {
                var replacement=await FindQuickServer(server,token);
                if(replacement!=null)await ConnectAsync(replacement);
            }
        }
        finally
        {
            restoring=false;
            if(connection==null && !token.IsCancellationRequested) ScheduleRecovery(server);
            UpdateControls();
        }
    }

    private async Task DisconnectAsync(bool preserveIntent=false)
    {
        if(!preserveIntent) { WritePreference("ConnectionIntent","0"); failedProfile=null; }
        automaticTesting = false; if(!testRunning) EndSteps();
        automaticCancelRequested = false;
        var session = connection;
        recoverAt=null;
        connection = null;
        StatusText = "Отключение…";
        try
        {
            try
            {
                if (systemTun is not null) await systemTun.DisposeAsync();
                if (systemProxy is not null) await systemProxy.StopAsync();
            }
            finally { systemTun = null; tunServerId = null; tunProxyHosts = null; systemProxy = null; await CloseTransports(session); }
        }
        finally
        {
            powerButton.ClearProgress();
            ApplyPendingSettings();
            proxyLabel.Text = "Локальный SOCKS не запущен";
            StatusText = "Отключено.";
        }
    }

    private void UpdateConnectionStatus()
    {
        coreLabel.Text = "Движок " +
            EngineSettings.Name(connection?.CurrentEngine ?? engineSettings.Manual);
        string? activeId = ActiveServerId;
        var activeProfile = catalog.Servers.FirstOrDefault(s => s.Id == activeId);
        activeProfileLabel.Text = "Активный профиль — " + (activeProfile?.Name ?? "нет");
        if (connection is null)
        {
            qualitySession=null;qualityServer=null;connectionLatency=null;nextQualityCheck=DateTimeOffset.MinValue;
            if(recoverAt is {} due && !busy && !closing && !preview && DateTime.UtcNow>=due)
            {
                recoverAt=null;
                if(preferences.Restore || autoMode) Run(async ()=>{
                    backgroundRetry=true;
                    try { await ResumeConnection(autoMode && !preferences.FastAutoRecovery?null:recoverServer,false,preferences.RecoveryFallback); }
                    finally
                    {
                        backgroundRetry=false;
                        if(autoMode && connection==null && preferences.Restore && !closing && operation?.IsCancellationRequested!=true)
                            ScheduleRecovery(recoverServer);
                    }
                });
            }
            return;
        }
        if(activeId!=null && !preview && ReadPreference("ConnectionIntent")!="1") WritePreference("ConnectionIntent","1");
        if(activeId!=null && activeId!=lastConnected && !preview)
        {
            lastConnected=activeId;
            WritePreference("ConnectionIntent","1");
            WritePreference("LastConnected",activeId);
        }
        if (systemTun?.Completion.IsCompleted == true && !busy)
        {
            var failure = systemTun.FailureStage;
            bool retry = tunSettings?.RetryOnce == true && !RestartRequired && systemTun.Completion.IsCompletedSuccessfully
                && DateTimeOffset.UtcNow - lastTunRetry > TimeSpan.FromMinutes(5);
            Run(async () =>
            {
                await DisconnectAsync(preserveIntent:true);
                if((preferences.Restore || autoMode) && !closing) { ScheduleRecovery(activeId ?? lastConnected); return; }
                if (retry && !closing && tunSettings != null)
                {
                    lastTunRetry = DateTimeOffset.UtcNow;
                    if (autoMode) await AutoAsync(); else await ConnectAsync();
                    return;
                }
                StatusText = failure is { } stage
                    ? "TUN остановлен после сбоя. " + SystemTunException.ExplainStartup(stage)
                    : "TUN остановлен. Проверьте состояние восстановления.";
            });
            return;
        }
        if (systemTun is not null && connection is { CurrentServerId: not null } active && !busy && !tunStarting)
        {
            var hosts = active.ProxyHosts;
            bool sameHosts = tunProxyHosts is null ? hosts is null :
                hosts is not null && tunProxyHosts.SequenceEqual(hosts, StringComparer.Ordinal);
            AdoptTransport(active);
            if(systemTun.CanUpdateRoutes && (!sameHosts || !tunDirectHosts.SequenceEqual(active.DirectHosts)))ApplyLiveLists(true);
        }
        if (systemProxy is { IsGuardRunning: false } && !busy)
        {
            Run(async () => { await LostConnection(); StatusText = "Помощник восстановления завершился. Подключение остановлено."; });
            return;
        }
        if(activeId!=null && connection.Port is int qualityPort && !busy && !closing)
        {
            if(qualitySession!=connection || qualityServer!=activeId)
            {
                qualitySession=connection;qualityServer=activeId;connectionLatency=null;
                nextQualityCheck=DateTimeOffset.MinValue;
            }
            if(!checkingQuality && DateTimeOffset.UtcNow>=nextQualityCheck)
            {
                nextQualityCheck=DateTimeOffset.UtcNow.AddMinutes(preferences.RecoveryMinutes);
                CheckConnectionQuality(connection,activeId,qualityPort);
            }
        }
        if (connection.Monitor?.IsCompleted == true || (connection.Port is not null && !connection.IsRunning))
        {
            if (!busy) Run(async () => { await LostConnection(); StatusText = "Работа ядра или монитора завершилась."; });
            return;
        }
        if (connection.Port is int port && connection.IsRunning)
        {
            if (tunSettings is not null && systemTun is null) return;
            if (tunSettings is null && systemProxy is null && connection.HttpPort is not null && !busy)
            {
                var session = connection;
                Run(async () =>
                {
                    try { await ActivateSystemProxyAsync(session); }
                    catch { await LostConnection(); throw; }
                });
                return;
            }
            string address = systemTun is not null
                ? systemTun.FailureStage is { } failure ? "TUN: сбой проверки трафика. " + SystemTunException.ExplainStartup(failure)
                  : systemTun.ProxyHealthy ? "Системный TUN подключён" : "TUN работает. Прокси недоступен."
                : $"SOCKS5 127.0.0.1:{port}";
            if (proxyLabel.Text != address)
            {
                proxyLabel.Text = address;
                if(systemTun is {} tunnel)
                {
                    if(tunnel.FailureStage!=null || !tunnel.ProxyHealthy)Notice(address);
                    else StatusText=address;
                }
                else if (connection.Monitor is null) StatusText = "Прокси Windows включён.";
            }
        }
    }

    private void Post(Action action)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke(action); }
        catch (InvalidOperationException) { }
    }

    private bool exitReady;
    private async void OnClosing(object? sender, FormClosingEventArgs e)
    {
        if(exitReady)return;
        if(closing){ e.Cancel=true;return; }
        bool exitingTray=exitTray;
        exitTray=false;
        if(!preview && e.CloseReason==CloseReason.UserClosing)
        {
            if(settingsPage!=null && (!LeavePage() || !exitingTray)){e.Cancel=true;return;}
            if(preferences.Tray && !exitingTray){e.Cancel=true;HideToTray();return;}
        }
        if(dirty && !preview)
        {
            Changed();
            if(dirty){e.Cancel=true;return;}
        }
        closing=true;
        timer.Stop();
        recoverAt=null;
        if(trayIcon!=null)trayIcon.Visible=false;
        if(!busy && connection==null && directSession==null){exitReady=true;return;}
        e.Cancel=true;
        Hide();
        await Task.Yield();
        try
        {
            operation?.Cancel();
            while(busy) await Task.Delay(50);
            if(dirty && !preview)
            {
                Changed();
                if(dirty){closing=false;timer.Start();Restore();return;}
            }
            if(directSession!=null)await StopDirectAsync();
            if(connection!=null)await DisconnectAsync(preserveIntent:true);
        }
        catch(Exception ex)
        {
            System.Diagnostics.Debug.WriteLine(ex.GetType().Name);
            if(!preview)MessageBox.Show("Не удалось подтвердить восстановление сети. Проверьте подключение после выхода.","Seeker",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }
        exitReady=true;
        Close();
    }

    private sealed record SourceItem(string Id, string Host)
    {
        public override string ToString() => Host;
    }
}
